"""Thin isolated wrapper around muse.ai HTTPS endpoints + muse_cli.Gateway."""

from __future__ import annotations

import base64
import datetime as dt
import email.utils
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from curl_cffi import CurlECode, CurlOpt, requests as rq
from curl_cffi.requests import WebSocket
from curl_cffi.requests.exceptions import CurlError
from curl_cffi.requests.websockets import WebSocketTimeout
from muse_cli import cli as muse_cli_ops
from muse_cli.gateway import (
    GATEWAY_HOST,
    HATCH_APP_ID,
    UA,
    Gateway as _UpstreamGateway,
    GatewayError,
    _hatch_headers,
    media_path,
)
from noise.connection import Keypair, NoiseConnection

from .cookies import (
    EPHEMERAL_AUTH_COOKIES,
    ONE_TAP_COOKIE,
    SESS_COOKIE,
    VML_COOKIE,
    apply_set_cookie_headers,
    clean_auth_cookies,
    finalize_cookie_dict,
)
from .crypto import sanitize_error
from .voice_protocol import (
    VoiceProtocolError,
    build_answer_sdp,
    build_join_body,
    mint_server_identity,
    parse_join_reply,
)

voice_logger = logging.getLogger("muse_warden.voice")


class MuseClientError(RuntimeError):
    """Base error for Muse protocol interactions."""


class CookieExpiredError(MuseClientError):
    """HTTP 401/403 on cookie-authenticated muse.ai endpoints."""


class OneTapRenewalError(MuseClientError):
    """Non-retryable rejection during muse.ai native One-Tap silent session renewal."""


class BearerRejectedError(MuseClientError):
    """HTTP 401/403 on Bearer-authenticated endpoints (cached access_token may be stale)."""


class RateLimitError(MuseClientError):
    """HTTP 429 rate limit with optional Retry-After seconds."""

    def __init__(
        self,
        message: str,
        retry_after_sec: float | None = None,
        *,
        join_not_admitted: bool = False,
        side_session_deleted: bool = False,
        wss_route: str | None = None,
    ) -> None:
        super().__init__(message)
        self.retry_after_sec = retry_after_sec
        self.join_not_admitted = join_not_admitted
        self.side_session_deleted = side_session_deleted
        self.wss_route = wss_route


class VmSleepingError(MuseClientError):
    """VM is sleeping / unavailable and requires /api/hatch/vm/wake."""


class TransientGatewayError(MuseClientError):
    """Retryable network, timeout, 5xx, or Noise handshake error."""


class GatewayTimeoutError(TransientGatewayError):
    """Timeout during Gateway WebSocket connect or vm.health (may indicate sleeping VM or outage)."""


class GatewayWakeNeededError(TransientGatewayError):
    """WebSocket upgrade refused with 502/503/504 indicating hibernated/restarting VM."""


class GatewayUpgradeAuthError(TransientGatewayError):
    """WebSocket upgrade rejected with 401/403 (stale hatch/access token or IP block)."""


class SessionNotFoundError(MuseClientError):
    """Target Muse side-chat session does not exist on the VM (404 / not_found)."""


class ApprovalNotFoundError(MuseClientError):
    """Target Sentinel approval does not exist or is not pending for this session."""


class MediaNotFoundError(MuseClientError):
    """Target sandbox media file does not exist or is no longer registered."""


class MediaTooLargeError(MuseClientError):
    """Target sandbox media file exceeds Test Chat streaming size limit."""


class SessionStartUnknownError(MuseClientError):
    """Outcome of session.start RPC is ambiguous (timeout/reset/5xx/missing-id after send)."""


class SendDeliveryUnknownError(MuseClientError):
    """Outcome of chat.stream RPC is ambiguous (timeout/reset/5xx after send)."""


class VoiceCallCancelledError(MuseClientError):
    """Test call was cancelled before upstream voice.calls.join was dispatched."""


class VoiceJoinRejectedError(VoiceProtocolError):
    """Upstream voice.calls.join explicitly rejected the call (HTTP 4xx before admission)."""

    def __init__(
        self,
        message: str,
        *,
        status: int,
        error_code: str | None = None,
        side_session_deleted: bool = False,
        wss_route: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = int(status)
        self.error_code = error_code
        self.side_session_deleted = side_session_deleted
        self.wss_route = wss_route


def parse_retry_after(header_value: str | None) -> float | None:
    if not header_value:
        return None
    val = header_value.strip()
    if not val:
        return None
    try:
        secs = float(val)
        return max(0.0, secs)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(val)
        return max(0.0, dt.timestamp() - time.time())
    except Exception:
        return None


_CUSTOM_HATCH_REACTIONS = {
    "hatch:facebook_thumbs_up_v1": "👍",
    "hatch:heart_v1": "🫶",
}


def normalize_reaction_emojis(raw: Any) -> list[str]:
    """Normalize Muse message reaction emojis (including Hatch custom reaction tokens)."""
    candidates: list[str] = []

    def _collect(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str):
            item = val.strip()
            if not item:
                return
            if item in _CUSTOM_HATCH_REACTIONS:
                candidates.append(_CUSTOM_HATCH_REACTIONS[item])
            elif not item.startswith("hatch:"):
                candidates.append(item[:16])
            return
        if isinstance(val, dict):
            for key in ("emoji", "reaction", "value", "kind"):
                if val.get(key) is not None:
                    _collect(val.get(key))
                    return
            return
        if isinstance(val, (list, tuple)):
            for entry in val:
                _collect(entry)

    _collect(raw)
    seen: set[str] = set()
    out: list[str] = []
    for em in candidates:
        if em not in seen:
            seen.add(em)
            out.append(em)
            if len(out) >= 12:
                break
    return out


_SAFE_INLINE_MEDIA_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "image/avif",
        "video/mp4",
        "video/webm",
        "video/quicktime",
        "audio/mpeg",
        "audio/mp3",
        "audio/wav",
        "audio/x-wav",
        "audio/ogg",
        "audio/mp4",
        "audio/aac",
        "audio/flac",
        "audio/webm",
    }
)
_EXT_TO_MEDIA_KIND: dict[str, str] = {
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".webp": "image",
    ".gif": "image",
    ".avif": "image",
    ".bmp": "image",
    ".mp4": "video",
    ".webm": "video",
    ".mov": "video",
    ".m4v": "video",
    ".ogv": "video",
    ".mp3": "audio",
    ".wav": "audio",
    ".ogg": "audio",
    ".m4a": "audio",
    ".aac": "audio",
    ".flac": "audio",
    ".opus": "audio",
}


def classify_media_kind(
    kind_hint: str | None, mime: str | None, path_or_url: str | None
) -> str:
    norm_mime = str(mime or "").split(";", 1)[0].strip().lower()
    if norm_mime == "image/svg+xml":
        return "file"
    if norm_mime.startswith("image/"):
        return "image"
    if norm_mime.startswith("video/"):
        return "video"
    if norm_mime.startswith("audio/"):
        return "audio"

    raw_path = str(path_or_url or "").split("?", 1)[0].split("#", 1)[0].lower()
    _, ext = os.path.splitext(raw_path)
    if ext in _EXT_TO_MEDIA_KIND:
        return _EXT_TO_MEDIA_KIND[ext]

    hint = str(kind_hint or "").strip().lower()
    if hint in ("image", "video", "audio"):
        return hint
    return "file"


def safe_media_content_type(
    raw_mime: str | None, fallback_path: str | None
) -> tuple[str, bool]:
    """Return (safe_content_type, inline_allowed); forces SVG/HTML/unknown to octet-stream download."""
    norm = str(raw_mime or "").split(";", 1)[0].strip().lower()
    if not norm or norm == "application/octet-stream":
        guessed, _ = mimetypes.guess_type(str(fallback_path or "").split("?", 1)[0])
        if guessed:
            norm = guessed.lower()
    if norm in _SAFE_INLINE_MEDIA_MIMES:
        return norm, True
    return "application/octet-stream", False


def sanitize_external_url(url: Any) -> str | None:
    if not isinstance(url, str):
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return cleaned


def detect_public_media_kind(url: str | None) -> str | None:
    safe = sanitize_external_url(url)
    if not safe:
        return None
    parsed = urllib.parse.urlsplit(safe)
    host = (parsed.hostname or "").lower()
    if not (
        host == "muse.ai"
        or host.endswith(".muse.ai")
        or host.endswith(".metaaivm.com")
    ):
        return None
    _, ext = os.path.splitext((parsed.path or "").lower())
    kind = _EXT_TO_MEDIA_KIND.get(ext)
    return kind if kind in ("image", "video", "audio") else None


class _WardenGateway(_UpstreamGateway):
    """Gateway subclass honoring one absolute deadline, optional proxy, and Warden-owned wakes."""

    def __init__(
        self,
        vm_id: str,
        hatch_token: str,
        *,
        proxy_url: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.vm_id = vm_id
        deadline = time.monotonic() + max(1.0, float(timeout))
        url = (
            f"wss://{GATEWAY_HOST}/v1/noise?vm_id={vm_id}"
            f"&auth_token={urllib.parse.quote(hatch_token, safe='')}"
            f"&app_id={HATCH_APP_ID}"
        )
        status: int | None = None

        def _response_header(line: bytes) -> int:
            nonlocal status
            match = re.match(rb"HTTP/\S+ (\d{3})(?:\s|$)", line)
            if match:
                status = int(match[1])
            return len(line)

        self.ws = WebSocket()
        connect_kw: dict[str, Any] = {
            "impersonate": "chrome",
            "timeout": max(0.5, deadline - time.monotonic()),
            "verify": True,
            "curl_options": {CurlOpt.HEADERFUNCTION: _response_header},
        }
        if proxy_url:
            connect_kw["proxy"] = proxy_url

        try:
            self.ws.connect(url, **connect_kw)
        except CurlError as exc:
            self.close()
            if isinstance(exc, rq.exceptions.Timeout) or exc.code == CurlECode.OPERATION_TIMEDOUT:
                raise TimeoutError("gateway connect timed out") from None
            if status is not None and status >= 300:
                raise GatewayError(
                    status,
                    {"error": f"Muse's gateway refused the WebSocket connection (HTTP {status})."},
                ) from None
            raise GatewayError(
                -1,
                {"error": f"Could not open a WebSocket to Muse's gateway (curl error {exc.code})."},
            ) from None
        except rq.exceptions.Timeout:
            self.close()
            raise TimeoutError("gateway connect timed out") from None
        except BaseException:
            self.close()
            raise

        try:
            noise = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
            noise.set_as_initiator()
            noise.set_keypair_from_private_bytes(Keypair.STATIC, os.urandom(32))
            noise.start_handshake()

            for step in range(2):
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("gateway handshake timed out")
                self.ws.send_bytes(bytes(noise.write_message(b"")), timeout=rem)
                if step == 0:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("gateway handshake timed out")
                    m2, _ = self.ws.recv(timeout=rem)
                    noise.read_message(bytes(m2))
            assert noise.handshake_finished
        except (WebSocketTimeout, rq.exceptions.Timeout):
            self.close()
            raise TimeoutError("gateway handshake timed out") from None
        except BaseException:
            self.close()
            raise
        self.noise = noise
        self.stream = 1
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._chunks = {}


Gateway = _WardenGateway


class MuseClient:
    """Stateless per-call wrapper around muse.ai HTTPS + muse_cli.Gateway."""

    supports_cookie_harvest: bool = True

    def __init__(
        self,
        http_timeout_sec: float = 15.0,
        gateway_timeout_sec: float = 20.0,
        proxy_url: str = "",
        proxy_wss_mode: str = "hybrid",
        voice_proxy_wss_mode: str = "always",
    ) -> None:
        self.http_timeout_sec = http_timeout_sec
        self.gateway_timeout_sec = gateway_timeout_sec
        self.proxy_url = proxy_url.strip()
        mode = (proxy_wss_mode or "hybrid").strip().lower()
        if mode not in ("always", "hybrid", "direct"):
            raise ValueError(f"Unsupported proxy_wss_mode: {proxy_wss_mode!r}")
        self.proxy_wss_mode = mode
        vmode = (voice_proxy_wss_mode or "always").strip().lower()
        if vmode not in ("always", "hybrid", "direct", "inherit"):
            raise ValueError(f"Unsupported voice_proxy_wss_mode: {voice_proxy_wss_mode!r}")
        self.voice_proxy_wss_mode = vmode

    def _effective_wss_mode(self, *, voice: bool = False) -> str:
        if voice:
            return self.proxy_wss_mode if self.voice_proxy_wss_mode == "inherit" else self.voice_proxy_wss_mode
        return self.proxy_wss_mode

    @staticmethod
    def _extract_gateway_error_code(payload: Any) -> str | None:
        raw = payload
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        parsed: Any = raw if isinstance(raw, dict) else None
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "").strip()
                if code:
                    return code[:40]
            elif isinstance(err, str):
                code = err.strip()
                if code:
                    return code[:40]
        return None

    def _session_kwargs(self) -> dict[str, Any]:
        kw: dict[str, Any] = {"impersonate": "chrome"}
        if self.proxy_url:
            kw["proxies"] = {"http": self.proxy_url, "https": self.proxy_url}
        return kw

    @staticmethod
    def _raise_for_http_error(endpoint: str, resp: Any, bearer_auth: bool = False) -> None:
        status = int(resp.status_code)
        body_preview = sanitize_error(getattr(resp, "text", "") or "", max_len=140)
        if status in (401, 403):
            if bearer_auth:
                raise BearerRejectedError(f"{endpoint} HTTP {status}: {body_preview}")
            raise CookieExpiredError(f"{endpoint} HTTP {status}: {body_preview}")
        if status == 429:
            retry_after = parse_retry_after(
                resp.headers.get("Retry-After") if getattr(resp, "headers", None) else None
            )
            raise RateLimitError(
                f"{endpoint} HTTP 429 rate limited",
                retry_after_sec=retry_after,
            )
        raise TransientGatewayError(f"{endpoint} HTTP {status}: {body_preview}")

    @staticmethod
    def _extract_set_cookies(resp: Any) -> list[str]:
        headers = getattr(resp, "headers", None)
        if headers is None:
            return []
        if hasattr(headers, "get_list"):
            vals = headers.get_list("set-cookie")
            return [str(v) for v in vals if v]
        if hasattr(headers, "getlist"):
            vals = headers.getlist("Set-Cookie") or headers.getlist("set-cookie")
            return [str(v) for v in vals if v]
        if hasattr(headers, "get_all"):
            vals = headers.get_all("Set-Cookie") or headers.get_all("set-cookie")
            return [str(v) for v in vals if v]
        if isinstance(headers, Mapping):
            out: list[str] = []
            for k, v in headers.items():
                if str(k).lower() == "set-cookie":
                    if isinstance(v, (list, tuple)):
                        out.extend(str(item) for item in v if item)
                    elif v:
                        out.append(str(v))
            return out
        return []

    @classmethod
    def _emit_set_cookies(
        cls,
        resp: Any,
        cookie_sink: Callable[[list[str]], None] | None,
    ) -> None:
        if cookie_sink is None:
            return
        raw_list = cls._extract_set_cookies(resp)
        if raw_list:
            cookie_sink(raw_list)

    def _post_json(
        self,
        url: str,
        endpoint: str,
        cookies: str,
        access_token: str | None = None,
        json_body: dict[str, Any] | None = None,
        raw_data: bytes | None = None,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        headers = _hatch_headers(cookies, access_token)
        req_timeout = (
            self.http_timeout_sec
            if timeout is None
            else min(self.http_timeout_sec, max(1.0, float(timeout)))
        )
        try:
            with rq.Session(**self._session_kwargs()) as session:
                kwargs: dict[str, Any] = {
                    "headers": headers,
                    "timeout": req_timeout,
                }
                if json_body is not None:
                    kwargs["json"] = json_body
                elif raw_data is not None:
                    kwargs["data"] = raw_data
                resp = session.post(url, **kwargs)
        except Exception as exc:
            raise TransientGatewayError(f"{endpoint} request error: {sanitize_error(str(exc))}") from exc

        if resp.status_code != 200:
            self._raise_for_http_error(endpoint, resp, bearer_auth=(access_token is not None))
        self._emit_set_cookies(resp, cookie_sink)
        try:
            data = resp.json() if resp.text else {}
        except ValueError as exc:
            raise TransientGatewayError(f"{endpoint} returned non-JSON") from exc
        if not isinstance(data, dict):
            raise TransientGatewayError(f"{endpoint} unexpected payload type")
        return resp.status_code, data

    def fetch_access_token(
        self,
        cookies: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> str:
        _, data = self._post_json(
            "https://muse.ai/api/auth/check",
            "auth/check",
            cookies=cookies,
            raw_data=b"",
            timeout=timeout,
            cookie_sink=cookie_sink,
        )
        token = data.get("access_token")
        if not token:
            raise CookieExpiredError("auth/check missing access_token")
        return str(token)

    def fetch_session_info(
        self,
        cookies: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> dict[str, Any]:
        headers = _hatch_headers(cookies)
        req_timeout = (
            self.http_timeout_sec
            if timeout is None
            else min(self.http_timeout_sec, max(1.0, float(timeout)))
        )
        try:
            with rq.Session(**self._session_kwargs()) as session:
                resp = session.get(
                    "https://muse.ai/api/session",
                    headers=headers,
                    timeout=req_timeout,
                )
        except Exception as exc:
            raise TransientGatewayError(f"api/session request error: {sanitize_error(str(exc))}") from exc

        if resp.status_code != 200:
            self._raise_for_http_error("api/session", resp)
        # Always harvest Set-Cookie before evaluating status/vm_id so rotated cookies
        # from sleeping/unavailable VMs are never discarded.
        self._emit_set_cookies(resp, cookie_sink)
        try:
            info = resp.json()
        except ValueError as exc:
            raise TransientGatewayError("api/session returned non-JSON") from exc
        if not isinstance(info, dict):
            raise TransientGatewayError("api/session unexpected payload type")
        if "vm_id" not in info or not info.get("vm_id"):
            status_val = str(info.get("status", "")).lower()
            if status_val == "unavailable" or "vm_resolution_issue" in info:
                raise VmSleepingError(f"VM unavailable ({status_val or 'unavailable'})")
            raise TransientGatewayError(
                f"api/session missing vm_id: {sanitize_error(str(info), max_len=120)}"
            )
        return info

    def fetch_hatch_token(
        self,
        cookies: str,
        access_token: str,
        vm_id: str,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> str:
        _, data = self._post_json(
            "https://muse.ai/api/hatch/token",
            "hatch/token",
            cookies=cookies,
            access_token=access_token,
            json_body={"vmAddress": f"wss://{vm_id}.metaaivm.com/", "vmName": vm_id},
            timeout=timeout,
            cookie_sink=cookie_sink,
        )
        token = data.get("token")
        if not token:
            raise TransientGatewayError("hatch/token missing token")
        return str(token)

    def wake_vm(
        self,
        cookies: str,
        access_token: str,
        vm_id: str,
        retry_count: int = 0,
        timeout: float | None = None,
        *,
        cookie_sink: Callable[[list[str]], None] | None = None,
    ) -> dict[str, Any]:
        # Always pass Bearer access_token in header, matching muse_cli.cli.cmd_wake.
        _, data = self._post_json(
            "https://muse.ai/api/hatch/vm/wake",
            "hatch/vm/wake",
            cookies=cookies,
            access_token=access_token,
            json_body={"vm_id": vm_id, "retry_count": retry_count},
            timeout=timeout,
            cookie_sink=cookie_sink,
        )
        return data

    def renew_one_tap(
        self,
        cookies_map: Mapping[str, str],
        cookies_exp: Mapping[str, int] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Silently renew hatch_sess (+30d), device (+30d), and __Host-hatch_one_tap (+90d)."""
        base_cookies, base_exp = clean_auth_cookies(cookies_map, cookies_exp)
        if not base_cookies.get(ONE_TAP_COOKIE):
            raise OneTapRenewalError("Account lacks __Host-hatch_one_tap cookie")

        flow_jar: dict[str, str] = {
            k: v
            for k, v in base_cookies.items()
            if k not in (SESS_COOKIE, VML_COOKIE) and k not in EPHEMERAL_AUTH_COOKIES
        }
        flow_exp: dict[str, int] = {k: v for k, v in base_exp.items() if k in flow_jar}

        base_headers = {
            "User-Agent": UA,
            "Accept": "*/*",
            "Content-Type": "application/json",
            "Origin": "https://muse.ai",
            "Referer": "https://muse.ai/login",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Dest": "empty",
        }
        req_timeout = (
            self.http_timeout_sec
            if timeout is None
            else min(self.http_timeout_sec, max(1.0, float(timeout)))
        )

        def _post_native(
            session: Any,
            endpoint: str,
            payload: dict[str, Any],
            csrf_token: str | None = None,
        ) -> Any:
            hdrs = dict(base_headers)
            if csrf_token:
                hdrs["X-Hatch-CSRF-Token"] = csrf_token
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in flow_jar.items() if v)
            try:
                resp = session.post(
                    f"https://muse.ai/api/auth/native/{endpoint}",
                    headers=hdrs,
                    data=json.dumps(payload),
                    timeout=req_timeout,
                    allow_redirects=False,
                )
            except Exception as exc:
                raise TransientGatewayError(
                    f"one-tap /{endpoint} request error: {sanitize_error(str(exc))}"
                ) from exc

            status = int(resp.status_code)
            if status == 429:
                retry_after = parse_retry_after(
                    resp.headers.get("Retry-After") if getattr(resp, "headers", None) else None
                )
                raise RateLimitError(
                    f"one-tap /{endpoint} HTTP 429 rate limited",
                    retry_after_sec=retry_after,
                )
            if status >= 500:
                body_preview = sanitize_error(getattr(resp, "text", "") or "", max_len=140)
                raise TransientGatewayError(
                    f"one-tap /{endpoint} HTTP {status}: {body_preview}"
                )

            set_cookies = self._extract_set_cookies(resp)
            if set_cookies:
                apply_set_cookie_headers(
                    flow_jar,
                    flow_exp,
                    set_cookies,
                    ignore_deletions=False,
                    allow_ephemeral=True,
                )
            return resp

        with rq.Session(**self._session_kwargs()) as session:
            r_restart = _post_native(session, "restart", {})
            if int(r_restart.status_code) not in (200, 201):
                raise OneTapRenewalError(
                    f"one-tap /restart HTTP {r_restart.status_code}"
                )
            try:
                j_restart = r_restart.json() if r_restart.text else {}
            except ValueError as exc:
                raise TransientGatewayError("one-tap /restart returned non-JSON") from exc
            csrf = j_restart.get("csrf_token") if isinstance(j_restart, dict) else None
            if not isinstance(csrf, str) or not csrf.strip():
                raise OneTapRenewalError("one-tap /restart missing csrf_token")

            saved_accounts = (
                j_restart.get("saved_accounts") if isinstance(j_restart, dict) else None
            )
            if not isinstance(saved_accounts, list) or not saved_accounts:
                r_saved = _post_native(session, "saved-accounts", {}, csrf_token=csrf)
                if int(r_saved.status_code) != 200:
                    raise OneTapRenewalError(
                        f"one-tap /saved-accounts HTTP {r_saved.status_code}"
                    )
                try:
                    j_saved = r_saved.json() if r_saved.text else {}
                except ValueError as exc:
                    raise TransientGatewayError(
                        "one-tap /saved-accounts returned non-JSON"
                    ) from exc
                saved_accounts = (
                    j_saved.get("saved_accounts") if isinstance(j_saved, dict) else None
                )

            candidate = next(
                (
                    item
                    for item in (saved_accounts or [])
                    if isinstance(item, dict)
                    and isinstance(item.get("saved_account_id"), str)
                    and item["saved_account_id"].strip()
                    and item.get("one_tap_available", True) is not False
                ),
                None,
            )
            if not candidate:
                raise OneTapRenewalError("No saved One-Tap account available")

            r_login = _post_native(
                session,
                "one-tap-login",
                {
                    "saved_account_id": candidate["saved_account_id"],
                    "security_key_related_origins": False,
                },
                csrf_token=csrf,
            )
            login_status = int(r_login.status_code)
            if login_status not in (200, 201, 302, 303):
                raise OneTapRenewalError(
                    f"one-tap /one-tap-login rejected (HTTP {login_status})"
                )
            if login_status in (200, 201):
                try:
                    j_login = r_login.json() if r_login.text else {}
                except ValueError:
                    j_login = {}
                if isinstance(j_login, dict):
                    if j_login.get("one_tap") == "unavailable":
                        reason = sanitize_error(str(j_login.get("reason") or "unavailable"), max_len=80)
                        raise OneTapRenewalError(f"one-tap unavailable ({reason})")
                    if j_login.get("registration_state") == "two_factor_required":
                        raise OneTapRenewalError("one-tap requires 2FA")
                    if j_login.get("reactivation_required") is True:
                        raise OneTapRenewalError("one-tap requires account reactivation")

        if not flow_jar.get(SESS_COOKIE):
            raise OneTapRenewalError("one-tap-login did not issue a new hatch_sess")

        merged_cookies = {
            **{k: v for k, v in base_cookies.items() if k not in EPHEMERAL_AUTH_COOKIES},
            **{k: v for k, v in flow_jar.items() if v and k not in EPHEMERAL_AUTH_COOKIES},
        }
        merged_exp = {
            **{k: v for k, v in base_exp.items() if k not in EPHEMERAL_AUTH_COOKIES},
            **{k: v for k, v in flow_exp.items() if k not in EPHEMERAL_AUTH_COOKIES},
        }
        parsed = finalize_cookie_dict(merged_cookies, merged_exp)
        return {
            "parsed": parsed,
            "display_label": candidate.get("display_label"),
        }

    def _open_gateway_once(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        *,
        use_proxy: bool,
        timeout: float | None = None,
    ) -> _UpstreamGateway:
        effective_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        proxy_arg = self.proxy_url if (use_proxy and self.proxy_url) else None
        try:
            return Gateway(
                vm_id=vm_id,
                hatch_token=hatch_token,
                proxy_url=proxy_arg,
                timeout=effective_timeout,
            )
        except TimeoutError as exc:
            raise GatewayTimeoutError(f"Gateway connect timeout: {exc}") from exc
        except GatewayError as exc:
            if exc.status in (401, 403):
                raise GatewayUpgradeAuthError(
                    f"Gateway upgrade rejected: {sanitize_error(str(exc))}"
                ) from exc
            if exc.status in (502, 503, 504):
                raise GatewayWakeNeededError(
                    f"Gateway connect refused (VM likely sleeping): {sanitize_error(str(exc))}"
                ) from exc
            raise TransientGatewayError(sanitize_error(str(exc))) from exc
        except Exception as exc:
            msg = str(exc)
            low = msg.lower()
            if "401" in msg or "403" in msg:
                raise GatewayUpgradeAuthError(f"Gateway upgrade rejected: {sanitize_error(msg)}") from exc
            if (
                "refused websocket upgrade: 502" in low
                or "refused websocket upgrade: 503" in low
                or "refused websocket upgrade: 504" in low
            ):
                raise GatewayWakeNeededError(
                    f"Gateway connect refused (VM likely sleeping): {sanitize_error(msg)}"
                ) from exc
            raise TransientGatewayError(f"Gateway connect failed: {sanitize_error(msg)}") from exc

    def _connect_gateway(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        *,
        timeout: float | None = None,
        voice: bool = False,
        op: str = "gateway",
        trace_meta: dict[str, Any] | None = None,
    ) -> Gateway:
        effective_mode = self._effective_wss_mode(voice=voice)
        t0 = time.monotonic()
        route = "direct"
        fallback = False
        try:
            if not self.proxy_url or effective_mode == "direct":
                route = "direct"
                gw = self._open_gateway_once(
                    cookies, vm_id, access_token, hatch_token, use_proxy=False, timeout=timeout
                )
            elif effective_mode == "always":
                route = "proxy"
                gw = self._open_gateway_once(
                    cookies, vm_id, access_token, hatch_token, use_proxy=True, timeout=timeout
                )
            else:
                # hybrid: try direct first (fast/0 proxy bandwidth); fall back to proxy on 401/403 upgrade rejection
                try:
                    route = "direct"
                    gw = self._open_gateway_once(
                        cookies, vm_id, access_token, hatch_token, use_proxy=False, timeout=timeout
                    )
                except GatewayUpgradeAuthError:
                    if not self.proxy_url:
                        raise
                    route = "proxy_fallback"
                    fallback = True
                    gw = self._open_gateway_once(
                        cookies, vm_id, access_token, hatch_token, use_proxy=True, timeout=timeout
                    )
        except Exception as exc:
            connect_ms = int((time.monotonic() - t0) * 1000)
            if trace_meta is not None:
                trace_meta.update(
                    {
                        "wss_mode": effective_mode,
                        "wss_route": route,
                        "hybrid_fallback": fallback,
                        "connect_ms": connect_ms,
                    }
                )
            if voice:
                voice_logger.warning(
                    "voice_gw_connect_err op=%s vm=%s mode=%s route=%s fallback=%s connect_ms=%d err=%s",
                    op,
                    vm_id,
                    effective_mode,
                    route,
                    fallback,
                    connect_ms,
                    type(exc).__name__,
                )
            raise

        connect_ms = int((time.monotonic() - t0) * 1000)
        if trace_meta is not None:
            trace_meta.update(
                {
                    "wss_mode": effective_mode,
                    "wss_route": route,
                    "hybrid_fallback": fallback,
                    "connect_ms": connect_ms,
                }
            )
        if voice:
            voice_logger.info(
                "voice_gw_connect op=%s vm=%s mode=%s route=%s fallback=%s connect_ms=%d",
                op,
                vm_id,
                effective_mode,
                route,
                fallback,
                connect_ms,
            )
        return gw

    def probe_gateway(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        fetch_identity: bool = False,
    ) -> dict[str, Any]:
        gw = self._connect_gateway(cookies, vm_id, access_token, hatch_token)

        try:
            health = gw.call_json("chat.unread_count", timeout=self.gateway_timeout_sec)
            ident = None
            if fetch_identity:
                try:
                    ident = gw.call_json("identity", timeout=self.gateway_timeout_sec)
                except Exception:
                    ident = None
            return {"health": health, "identity": ident}
        except TimeoutError as exc:
            raise GatewayTimeoutError(f"chat.unread_count timeout: {exc}") from exc
        except GatewayError as exc:
            raise TransientGatewayError(sanitize_error(str(exc))) from exc
        except Exception as exc:
            raise TransientGatewayError(sanitize_error(str(exc))) from exc
        finally:
            gw.close()

    def list_sessions_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
    ) -> list[dict[str, Any]]:
        gw = self._connect_gateway(cookies, vm_id, access_token, hatch_token)
        try:
            res = gw.call_json("sessions.list", timeout=self.gateway_timeout_sec)
            return list(res.get("sessions", []))
        finally:
            gw.close()

    def send_chat_sync(
        self,
        cookies: str,
        vm_id: str,
        node_id: str,
        access_token: str,
        hatch_token: str,
        text: str,
        session_id: str | None = None,
        wait_timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Execute sequential chat.stream + chat.history reply polling (single Noise consumer)."""
        gw = self._connect_gateway(cookies, vm_id, access_token, hatch_token)
        try:
            scope = {"session_id": session_id} if session_id else {}
            history = gw.call_json(
                "chat.history",
                body={"limit": 1, **scope},
                timeout=self.gateway_timeout_sec,
            )
            baseline = max(
                (e.get("seq") or 0 for e in history.get("chat_events", [])),
                default=0,
            )
            params: dict[str, Any] = {
                "items": [{"type": "text", "text": text}],
                "node_id": node_id,
                "capabilities": {},
            }
            if session_id:
                params["session_id"] = session_id
            gw._open("chat.stream", body=params)

            deadline = time.monotonic() + wait_timeout
            while time.monotonic() < deadline:
                try:
                    h = gw.call_json(
                        "chat.history",
                        body={"limit": 10, **scope},
                        timeout=self.gateway_timeout_sec,
                    )
                except (GatewayError, TimeoutError):
                    time.sleep(1.0)
                    continue
                evs = sorted(h.get("chat_events", []), key=lambda e: e.get("seq", 0))
                for ev in evs:
                    if muse_cli_ops.is_reply(ev, baseline):
                        formatted = muse_cli_ops.fmt_event(ev)
                        return {
                            "seq": formatted.get("seq"),
                            "text": formatted.get("text") or "",
                            "resources": muse_cli_ops.event_resources(ev),
                            "raw": ev,
                        }
                time.sleep(1.0)
            raise TimeoutError(f"No assistant reply within {wait_timeout:.0f}s")
        finally:
            gw.close()

    # -- Ephemeral Test Chat Gateway Operations -------------------------------

    @staticmethod
    def _require_session_id(session_id: str) -> str:
        sid = (session_id or "").strip()
        if not sid:
            raise ValueError("session_id must be a non-empty string for scoped Test Chat")
        return sid

    @staticmethod
    def _is_session_missing_error(exc: GatewayError) -> bool:
        """Strictly distinguish missing-session 404s from 5xx/dependency errors."""
        if exc.status == -1 or exc.status >= 500:
            return False
        raw = exc.payload
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        elif isinstance(raw, dict):
            parsed = raw
        else:
            parsed = None

        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "").strip().lower()
                msg = str(err.get("message") or "").strip().lower()
                if code in ("not_found", "session_not_found"):
                    return True
                if "session not found" in msg:
                    return True
                if code:
                    return False
            elif isinstance(err, str):
                low_err = err.strip().lower()
                if low_err in ("not_found", "session_not_found") or "session not found" in low_err:
                    return True
                return False

        low = str(raw or "").lower()
        if exc.status == 404:
            if "route" in low:
                return False
            return "session" in low or "not_found" in low or not low.strip()
        return "session not found" in low

    @staticmethod
    def _is_session_active_conflict_error(exc: GatewayError) -> bool:
        """Detect session.delete rejection caused by an active/blocked run."""
        if exc.status == 409:
            return True
        if exc.status not in (-1, 400, 409, 423):
            return False
        raw = exc.payload
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        elif isinstance(raw, dict):
            parsed = raw
        else:
            parsed = None

        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "").strip().lower()
                kind = str(err.get("kind") or "").strip().lower()
                if code == "conflict" or kind == "conflict":
                    return True
            elif isinstance(err, str) and "conflict" in err.lower():
                return True

        low = str(raw or "").lower()
        return (
            "conflict" in low
            or "active run" in low
            or "still running" in low
            or "hasn't stopped" in low
        )

    @staticmethod
    def _approval_thread_id(item: dict[str, Any]) -> str:
        trace = item.get("runtime_request_trace")
        if isinstance(trace, dict) and trace.get("thread_id"):
            return str(trace["thread_id"]).strip()
        scope = item.get("scope")
        if isinstance(scope, dict):
            if scope.get("thread_id"):
                return str(scope["thread_id"]).strip()
            s_trace = scope.get("runtime_request_trace")
            if isinstance(s_trace, dict) and s_trace.get("thread_id"):
                return str(s_trace["thread_id"]).strip()
        for key in ("thread_id", "session_id"):
            if item.get(key):
                return str(item[key]).strip()
        return ""

    @classmethod
    def _extract_scoped_approvals(
        cls, res: Any, session_id: str
    ) -> list[dict[str, Any]] | None:
        """Filter a valid Sentinel snapshot strictly to side-chat `session_id`."""
        sid = (session_id or "").strip()
        if not sid or not isinstance(res, dict):
            return None
        items = res.get("pending")
        if not isinstance(items, list):
            items = res.get("pending_approvals")
        if not isinstance(items, list):
            return None

        by_id: dict[str, dict[str, Any]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "pending").strip().lower()
            if status != "pending":
                continue
            approval_id = str(item.get("approval_id") or "").strip()
            if not approval_id:
                continue
            if cls._approval_thread_id(item) != sid:
                continue

            raw_opts = item.get("decision_options")
            parsed_opts: list[str] = []
            if raw_opts is None or raw_opts == []:
                parsed_opts = ["allow_once", "deny"]
            elif isinstance(raw_opts, list):
                for opt in raw_opts:
                    kind = (
                        opt.get("kind")
                        if isinstance(opt, dict)
                        else (opt if isinstance(opt, str) else "")
                    )
                    norm = str(kind or "").strip().lower()
                    if norm in ("allow_once", "deny") and norm not in parsed_opts:
                        parsed_opts.append(norm)
            if approval_id in by_id:
                # Conflicting duplicate rows must not broaden the set of permitted decisions.
                previous = by_id[approval_id]["decision_options"]
                by_id[approval_id]["decision_options"] = [opt for opt in previous if opt in parsed_opts]
                continue

            display = item.get("display") if isinstance(item.get("display"), dict) else {}
            action_label = str(
                item.get("action_label") or display.get("action_label") or "Approval required"
            ).strip()[:200]
            display_name = str(
                item.get("display_name") or display.get("display_name") or ""
            ).strip()[:120]
            reason = str(
                item.get("short_explanation")
                or display.get("short_explanation")
                or item.get("reason")
                or display.get("reason")
                or ""
            ).strip()[:600]
            preview = str(item.get("payload_preview") or "").strip()[:800]
            req_ms = item.get("requested_at_ms")
            requested_at_ms = int(req_ms) if isinstance(req_ms, (int, float)) else None

            by_id[approval_id] = {
                "approval_id": approval_id,
                "action_label": action_label or "Approval required",
                "display_name": display_name,
                "reason": reason,
                "preview": preview,
                "decision_options": parsed_opts,
                "requested_at_ms": requested_at_ms,
            }
        return list(by_id.values())

    def start_test_session_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        title: str = "[warden-test]",
        timeout: float | None = None,
        on_created: Callable[[str], None] | None = None,
    ) -> str:
        """Create an isolated side chat via session.start, persist via callback, then best-effort rename."""
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            try:
                res = gw.call_json(
                    "session.start",
                    body={
                        "method": "/api/session/start",
                        "params": {"origin": "fresh", "lifecycle": "persistent"},
                    },
                    timeout=rpc_timeout,
                )
            except GatewayError as exc:
                if exc.status == 429:
                    raise RateLimitError("session.start rate limited") from exc
                if 400 <= exc.status < 500:
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc
                raise SessionStartUnknownError(
                    f"session.start failed ambiguously: {sanitize_error(str(exc))}"
                ) from exc
            except (TimeoutError, Exception) as exc:
                raise SessionStartUnknownError(
                    f"session.start timeout/error: {sanitize_error(str(exc))}"
                ) from exc

            sid = str((res or {}).get("session_id") or (res or {}).get("id") or "").strip()
            if not sid:
                raise SessionStartUnknownError("session.start returned no session_id")

            if on_created is not None:
                on_created(sid)

            if title:
                try:
                    gw.call_json(
                        "session.rename",
                        body={"session_id": sid, "title": title},
                        timeout=min(5.0, rpc_timeout),
                    )
                except Exception:
                    pass
            return sid
        finally:
            gw.close()

    def send_test_message_sync(
        self,
        cookies: str,
        vm_id: str,
        node_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        text: str,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Submit chat.stream to a scoped side chat and await 2xx + end_body send-echo."""
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            params: dict[str, Any] = {
                "items": [{"type": "text", "text": text}],
                "node_id": node_id,
                "capabilities": {},
                "session_id": sid,
            }
            try:
                gw.request("chat.stream", body=params, timeout=rpc_timeout)
            except GatewayError as exc:
                if self._is_session_missing_error(exc):
                    raise SessionNotFoundError(f"Session `{sid}` not found on VM") from exc
                if exc.status == 429:
                    raise RateLimitError("chat.stream rate limited") from exc
                if 400 <= exc.status < 500:
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc
                raise SendDeliveryUnknownError(
                    f"chat.stream failed ambiguously: {sanitize_error(str(exc))}"
                ) from exc
            except (TimeoutError, Exception) as exc:
                raise SendDeliveryUnknownError(
                    f"chat.stream timeout/disconnect: {sanitize_error(str(exc))}"
                ) from exc
            return {"sent": True}
        finally:
            gw.close()

    def fetch_test_history_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        limit: int = 40,
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch scoped side-chat history sorted ascending by seq."""
        events, _ = self.fetch_test_history_with_approvals_sync(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            session_id,
            limit=limit,
            timeout=timeout,
            include_approvals=False,
        )
        return events

    def fetch_test_history_with_approvals_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        limit: int = 40,
        timeout: float | None = None,
        *,
        include_approvals: bool = True,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None]:
        """Fetch scoped side-chat history plus best-effort session-scoped Sentinel approvals."""
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            rem_hist = max(1.0, deadline - time.monotonic())
            try:
                res = gw.call_json(
                    "chat.history",
                    body={"limit": limit, "session_id": sid},
                    timeout=rem_hist,
                )
            except GatewayError as exc:
                if self._is_session_missing_error(exc):
                    raise SessionNotFoundError(f"Session `{sid}` not found on VM") from exc
                if exc.status == 429:
                    raise RateLimitError("chat.history rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"chat.history timeout: {exc}") from exc
            except Exception as exc:
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            events = sorted(res.get("chat_events", []), key=lambda e: e.get("seq") or 0)

            if not include_approvals:
                return events, []
            rem_app = deadline - time.monotonic()
            approvals: list[dict[str, Any]] | None = None
            if rem_app > 1.0:
                try:
                    app_res = gw.call_json("egress.approvals", timeout=min(5.0, rem_app))
                    approvals = self._extract_scoped_approvals(app_res, sid)
                except Exception:
                    pass  # History is usable even when the approval snapshot is unavailable.
            return events, approvals
        finally:
            gw.close()

    def decide_test_approval_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        approval_id: str,
        decision: str,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Submit allow_once or deny for an approval strictly scoped to `session_id`."""
        sid = self._require_session_id(session_id)
        aid = (approval_id or "").strip()
        if not aid:
            raise ValueError("approval_id must be a non-empty string")
        norm_decision = (decision or "").strip().lower()
        if norm_decision not in ("allow_once", "deny"):
            raise ValueError("decision must be 'allow_once' or 'deny'")

        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            try:
                app_res = gw.call_json(
                    "egress.approvals",
                    timeout=min(8.0, max(1.0, deadline - time.monotonic())),
                )
            except GatewayError as exc:
                if exc.status == 429:
                    raise RateLimitError("egress.approvals rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"egress.approvals timeout: {exc}") from exc
            except Exception as exc:
                raise TransientGatewayError(sanitize_error(str(exc))) from exc

            scoped = self._extract_scoped_approvals(app_res, sid)
            if scoped is None:
                raise TransientGatewayError("Malformed egress.approvals snapshot")
            target = next((item for item in scoped if item["approval_id"] == aid), None)
            if target is None:
                raise ApprovalNotFoundError(
                    f"Approval `{aid}` not found or not pending for session `{sid}`"
                )
            allowed_opts = target.get("decision_options") or []
            if norm_decision not in allowed_opts:
                raise ValueError(f"Decision '{norm_decision}' not allowed for approval `{aid}`")

            rem_decide = max(1.0, deadline - time.monotonic())
            try:
                gw.call_json(
                    "egress.approval.decide",
                    path_params={"approval_id": aid},
                    body={"approval_id": aid, "decision": norm_decision},
                    timeout=min(10.0, rem_decide),
                )
            except GatewayError as exc:
                low = str(exc.payload or "").lower()
                if exc.status == 404 or "not_found" in low or "not pending" in low or "already" in low:
                    raise ApprovalNotFoundError(f"Approval `{aid}` no longer pending") from exc
                if exc.status == 429:
                    raise RateLimitError("egress.approval.decide rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"egress.approval.decide timeout: {exc}") from exc
            except Exception as exc:
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            return {"approval_id": aid, "decision": norm_decision, "ok": True}
        finally:
            gw.close()

    def delete_test_session_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        timeout: float | None = None,
    ) -> bool:
        """Delete a scoped side chat; unblocks running/approval-gated runs with deny+cancel+retry."""
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            def _try_delete(cap_sec: float) -> GatewayError | None:
                rem = max(1.0, deadline - time.monotonic())
                try:
                    gw.call_json(
                        "session.delete",
                        body={"method": "/api/session/delete", "session_id": sid},
                        timeout=min(cap_sec, rem),
                    )
                    return None
                except GatewayError as exc:
                    if self._is_session_missing_error(exc):
                        return None
                    if exc.status == 429:
                        raise RateLimitError("session.delete rate limited") from exc
                    return exc
                except TimeoutError as exc:
                    raise GatewayTimeoutError(f"session.delete timeout: {exc}") from exc
                except Exception as exc:
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc

            def _unblock_once() -> None:
                rem = deadline - time.monotonic()
                if rem > 1.2:
                    try:
                        app_res = gw.call_json("egress.approvals", timeout=min(4.0, rem))
                        for item in self._extract_scoped_approvals(app_res, sid) or []:
                            if "deny" not in item["decision_options"]:
                                continue
                            aid = item["approval_id"]
                            rem_d = deadline - time.monotonic()
                            if rem_d <= 1.0:
                                break
                            try:
                                gw.call_json(
                                    "egress.approval.decide",
                                    path_params={"approval_id": aid},
                                    body={"approval_id": aid, "decision": "deny"},
                                    timeout=min(4.0, rem_d),
                                )
                            except Exception:
                                pass
                    except Exception:
                        pass
                rem_c = deadline - time.monotonic()
                if rem_c > 1.2:
                    try:
                        gw.call_json(
                            "chat.cancel",
                            body={"session_id": sid},
                            timeout=min(4.0, rem_c),
                        )
                    except Exception:
                        pass

            first_err = _try_delete(rpc_timeout)
            if first_err is None:
                return True
            if not self._is_session_active_conflict_error(first_err):
                raise TransientGatewayError(sanitize_error(str(first_err))) from first_err

            last_err = first_err
            _unblock_once()
            for idx, delay in enumerate((0.3, 0.6, 1.2, 2.0, 2.5)):
                rem = deadline - time.monotonic()
                if rem <= 1.2:
                    break
                time.sleep(min(delay, max(0.0, rem - 1.2)))
                retry_err = _try_delete(5.0)
                if retry_err is None:
                    return True
                if not self._is_session_active_conflict_error(retry_err):
                    raise TransientGatewayError(sanitize_error(str(retry_err))) from retry_err
                last_err = retry_err
                if idx == 2:
                    _unblock_once()

            raise TransientGatewayError(
                f"session.delete conflict after cancel/deny: {sanitize_error(str(last_err))}"
            ) from last_err
        finally:
            gw.close()

    @classmethod
    def _normalize_subscribe_event(
        cls, raw: Any, session_id: str
    ) -> tuple[str, dict[str, Any]] | None:
        """Strictly scope and normalize a chat.subscribe NDJSON record for Test Chat."""
        if not isinstance(raw, dict):
            return None
        sid = (session_id or "").strip()
        if not sid:
            return None

        ev_name = str(raw.get("event") or raw.get("event_name") or "").strip()
        if not ev_name:
            return None
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else raw
        ts_raw = raw.get("ts_ms") if raw.get("ts_ms") is not None else payload.get("ts_ms")
        ts_ms = int(ts_raw) if isinstance(ts_raw, (int, float)) else int(time.time() * 1000)

        if ev_name == "approvals.snapshot":
            scoped = cls._extract_scoped_approvals(payload, sid)
            if scoped is None:
                return None
            return ("approvals", {"pending_approvals": scoped, "ts_ms": ts_ms})

        ev_sid = ""
        for container in (payload, raw):
            if not isinstance(container, dict):
                continue
            for key in ("session_id", "thread_id"):
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    ev_sid = val.strip()
                    break
            if ev_sid:
                break

        ev_is_thread: bool | None = None
        if isinstance(payload, dict) and isinstance(payload.get("is_thread"), bool):
            ev_is_thread = payload.get("is_thread")
        elif isinstance(raw.get("is_thread"), bool):
            ev_is_thread = raw.get("is_thread")

        if ev_is_thread is False:
            return None
        if ev_sid and ev_sid != sid:
            return None
        if ev_name in ("reactions.updated", "agent.status", "task.status") and ev_sid != sid:
            return None

        if ev_name == "agent.status":
            code = str(payload.get("activity_code") or "").strip()[:80]
            text = str(payload.get("activity_text") or "").strip()[:160]
            detail = str(payload.get("activity_detail") or "").strip()[:200]
            emoji = payload.get("activity_emoji")
            if not text and not code:
                return None
            return (
                "activity",
                {
                    "code": code,
                    "text": text,
                    "emoji": str(emoji).strip()[:16] if isinstance(emoji, str) and emoji.strip() else None,
                    "detail": detail,
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "task.status":
            status_val = str(payload.get("status") or "").strip().lower()
            if not status_val:
                return None
            return (
                "activity",
                {
                    "code": f"task:{status_val[:60]}",
                    "text": status_val.replace("_", " ").capitalize()[:120],
                    "emoji": None,
                    "detail": "",
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "delta.tool_start":
            name = str(payload.get("name") or payload.get("tool_type") or "tool").strip()[:100]
            return (
                "tool",
                {
                    "phase": "start",
                    "tool_id": str(payload.get("tool_id") or "").strip()[:120],
                    "name": name or "tool",
                    "summary": str(payload.get("summary") or "").strip()[:200],
                    "status": "running",
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "delta.tool_done":
            name = str(payload.get("name") or payload.get("tool_type") or "tool").strip()[:100]
            return (
                "tool",
                {
                    "phase": "done",
                    "tool_id": str(payload.get("tool_id") or "").strip()[:120],
                    "name": name or "tool",
                    "summary": str(payload.get("summary") or "").strip()[:200],
                    "status": str(payload.get("status") or "completed").strip()[:40],
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "delta.message_start":
            seq_val = payload.get("message_seq") or payload.get("seq") or raw.get("seq")
            return (
                "text_start",
                {
                    "message_id": str(payload.get("message_id") or "").strip()[:120],
                    "seq": int(seq_val) if isinstance(seq_val, int) else None,
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "delta.text_append":
            chunk = payload.get("text")
            if not isinstance(chunk, str) or not chunk:
                return None
            seq_val = payload.get("message_seq") or payload.get("seq") or raw.get("seq")
            return (
                "text_delta",
                {
                    "message_id": str(payload.get("message_id") or "").strip()[:120],
                    "seq": int(seq_val) if isinstance(seq_val, int) else None,
                    "text": chunk,
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "delta.message_done":
            seq_val = payload.get("message_seq") or payload.get("seq") or raw.get("seq")
            content = payload.get("display_text") or payload.get("content") or ""
            return (
                "text_done",
                {
                    "message_id": str(payload.get("message_id") or "").strip()[:120],
                    "seq": int(seq_val) if isinstance(seq_val, int) else None,
                    "status": str(payload.get("status") or "completed").strip()[:40],
                    "text": content if isinstance(content, str) else "",
                    "ts_ms": ts_ms,
                },
            )

        if ev_name == "reactions.updated":
            mid = str(payload.get("message_id") or "").strip()[:120]
            if not mid:
                return None
            raw_react = (
                payload.get("reactions")
                if "reactions" in payload
                else payload.get("reaction_emoji")
            )
            return (
                "reactions",
                {
                    "message_id": mid,
                    "reactions": normalize_reaction_emojis(raw_react),
                    "ts_ms": ts_ms,
                },
            )

        if ev_name in ("delta.presentation", "message.user", "message.assistant"):
            seq_val = payload.get("seq") or raw.get("seq")
            return (
                "history_hint",
                {
                    "event": ev_name,
                    "seq": int(seq_val) if isinstance(seq_val, int) else None,
                    "ts_ms": ts_ms,
                },
            )

        return None

    def stream_test_events_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        stop_event: threading.Event,
        on_event: Callable[[str, dict[str, Any]], None],
        *,
        after_chat_event_seq: int = 0,
        max_duration_sec: float = 240.0,
        connect_timeout: float | None = None,
    ) -> None:
        """Open a dedicated cancellable chat.subscribe stream scoped to `session_id`."""
        sid = self._require_session_id(session_id)
        conn_timeout = (
            self.gateway_timeout_sec if connect_timeout is None else max(1.0, float(connect_timeout))
        )
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=conn_timeout
        )
        end_deadline = time.monotonic() + max(10.0, float(max_duration_sec))
        try:
            body = {
                "after_stream_seq": 0,
                "after_chat_event_seq": max(0, int(after_chat_event_seq)),
                "capabilities": [
                    "chat_cancel",
                    "delta_stream",
                    "custom_reactions",
                    "custom_reactions_facebook_thumbs_up_v1",
                ],
                "session_id": sid,
            }
            stream_id = gw._open("chat.subscribe", body=body)
            buf = b""
            status: int | None = None
            err_chunks: list[bytes] = []
            ready_emitted = False

            def _emit_line(line_bytes: bytes) -> None:
                text = line_bytes.decode("utf-8", "replace").strip()
                if not text:
                    return
                try:
                    parsed = json.loads(text)
                except ValueError:
                    return
                norm = self._normalize_subscribe_event(parsed, sid)
                if norm is not None:
                    on_event(norm[0], norm[1])

            while not stop_event.is_set():
                rem = end_deadline - time.monotonic()
                if rem <= 0:
                    break
                try:
                    sf = gw._read_frame(deadline=time.monotonic() + min(1.0, rem))
                except TimeoutError:
                    continue
                except GatewayError as exc:
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc
                except Exception as exc:
                    if stop_event.is_set():
                        break
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc

                if sf.stream_id != stream_id:
                    continue
                kind = sf.WhichOneof("kind")
                if kind == "response":
                    status = int(sf.response.status)
                    chunk = bytes(sf.response.body)
                    if 200 <= status < 300:
                        if not ready_emitted:
                            ready_emitted = True
                            on_event(
                                "stream_ready",
                                {"muse_session_id": sid, "ts_ms": int(time.time() * 1000)},
                            )
                        if chunk:
                            buf += chunk
                    else:
                        if chunk:
                            err_chunks.append(chunk)
                    done = bool(sf.response.end_body)
                elif kind == "body_chunk" and status is not None:
                    chunk = bytes(sf.body_chunk.data)
                    if 200 <= status < 300:
                        if chunk:
                            buf += chunk
                    elif chunk:
                        err_chunks.append(chunk)
                    done = bool(sf.body_chunk.end_body)
                elif kind == "reset":
                    break
                else:
                    continue

                if status is not None and not (200 <= status < 300):
                    if done or err_chunks:
                        err_text = b"".join(err_chunks)[:500].decode("utf-8", "replace")
                        gw_err = GatewayError(status, err_text)
                        if self._is_session_missing_error(gw_err):
                            raise SessionNotFoundError(f"Session `{sid}` not found on VM")
                        if status == 429:
                            raise RateLimitError("chat.subscribe rate limited")
                        raise TransientGatewayError(sanitize_error(str(gw_err)))
                    continue

                if len(buf) > 512 * 1024:
                    buf = buf[-(128 * 1024) :]

                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        _emit_line(line)

                if done:
                    break

            if buf.strip() and not stop_event.is_set():
                _emit_line(buf)
        finally:
            gw.close()

    def stream_test_media_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        sandbox_ref: str,
        stop_event: threading.Event,
        on_headers: Callable[[str, int | None], None],
        on_chunk: Callable[[bytes], None],
        *,
        max_bytes: int = 50 * 1024 * 1024,
        fallback_mime: str | None = None,
        timeout_sec: float = 120.0,
    ) -> None:
        """Stream bytes from VM sandbox `/media/raw/...` over a dedicated Noise tunnel."""
        raw_path = media_path(sandbox_ref)
        gw = self._connect_gateway(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            timeout=self.gateway_timeout_sec,
        )
        end_deadline = time.monotonic() + max(10.0, float(timeout_sec))
        try:
            route = {"method": "media.raw", "http": "GET", "path": raw_path}
            stream_id = gw._open("media.raw", route=route)
            status: int | None = None
            err_chunks: list[bytes] = []
            headers_sent = False
            total_bytes = 0

            while not stop_event.is_set():
                rem = end_deadline - time.monotonic()
                if rem <= 0:
                    raise GatewayTimeoutError("Media stream timed out")
                try:
                    sf = gw._read_frame(deadline=time.monotonic() + min(1.0, rem))
                except TimeoutError:
                    continue
                except GatewayError as exc:
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc
                except Exception as exc:
                    if stop_event.is_set():
                        break
                    raise TransientGatewayError(sanitize_error(str(exc))) from exc

                if sf.stream_id != stream_id:
                    continue
                kind = sf.WhichOneof("kind")
                if kind == "response":
                    status = int(sf.response.status)
                    data = bytes(sf.response.body)
                    done = bool(sf.response.end_body)
                    if 200 <= status < 300:
                        raw_hdrs = {
                            h.key.lower(): h.value
                            for h in (getattr(sf.response, "headers", ()) or ())
                        }
                        cl_val: int | None = None
                        if raw_hdrs.get("content-length"):
                            try:
                                cl_val = int(raw_hdrs["content-length"])
                            except ValueError:
                                cl_val = None
                        if cl_val is not None and cl_val > max_bytes:
                            raise MediaTooLargeError(
                                f"Media file exceeds {max_bytes // (1024 * 1024)} MB limit"
                            )
                        guessed_mime, _ = mimetypes.guess_type(raw_path.split("?", 1)[0])
                        ct = (
                            raw_hdrs.get("content-type")
                            or fallback_mime
                            or guessed_mime
                            or "application/octet-stream"
                        )
                        if not headers_sent:
                            headers_sent = True
                            on_headers(ct, cl_val)
                        if data:
                            total_bytes += len(data)
                            if total_bytes > max_bytes:
                                raise MediaTooLargeError(
                                    f"Media stream exceeds {max_bytes // (1024 * 1024)} MB limit"
                                )
                            on_chunk(data)
                    else:
                        if data:
                            err_chunks.append(data)
                elif kind == "body_chunk" and status is not None:
                    data = bytes(sf.body_chunk.data)
                    done = bool(sf.body_chunk.end_body)
                    if 200 <= status < 300:
                        if data:
                            total_bytes += len(data)
                            if total_bytes > max_bytes:
                                raise MediaTooLargeError(
                                    f"Media stream exceeds {max_bytes // (1024 * 1024)} MB limit"
                                )
                            on_chunk(data)
                    elif data:
                        err_chunks.append(data)
                elif kind == "reset":
                    raise TransientGatewayError("Media stream reset by VM")
                else:
                    continue

                if status is not None and not (200 <= status < 300):
                    if done or err_chunks:
                        err_text = b"".join(err_chunks)[:300].decode("utf-8", "replace")
                        if status == 404:
                            raise MediaNotFoundError("Media file not found on VM")
                        if status == 429:
                            raise RateLimitError("Media fetch rate limited")
                        raise TransientGatewayError(
                            f"media.raw HTTP {status}: {sanitize_error(err_text)}"
                        )
                    continue

                if done:
                    break
        finally:
            gw.close()

    # -- Cosmos WebRTC Voice Call Operations --------------------------------

    @staticmethod
    def _is_call_missing_error(exc: GatewayError) -> bool:
        """Strictly recognize call-level missing/already-ended responses (never bare 404 or 5xx)."""
        if exc.status == -1 or exc.status >= 500:
            return False
        raw = exc.payload
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        parsed = raw if isinstance(raw, dict) else None
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "").strip().lower()
                msg = str(err.get("message") or "").strip().lower()
                if code in ("call_not_found", "already_ended", "call_already_ended"):
                    return True
                if code == "not_found" and ("call" in msg or "session" in msg):
                    return True
                if "call not found" in msg or "already ended" in msg:
                    return True
                if code:
                    return False
            elif isinstance(err, str):
                low_err = err.strip().lower()
                return (
                    low_err in ("call_not_found", "already_ended", "call_already_ended")
                    or "call not found" in low_err
                    or "already ended" in low_err
                )
        if exc.status in (400, 404, 409, 410):
            low = str(raw or "").lower()
            return (
                "call not found" in low
                or "call_not_found" in low
                or "already ended" in low
                or "already_ended" in low
            )
        return False

    @staticmethod
    def _normalize_endpoint(ep_raw: Any) -> dict[str, Any]:
        if not isinstance(ep_raw, dict) or not ep_raw.get("host"):
            raise VoiceProtocolError("voice.calls.media_endpoint returned no host")
        if not ep_raw.get("enable_media_to_cosmos"):
            raise VoiceProtocolError(
                "This account does not have Cosmos voice enabled (enable_media_to_cosmos=false)."
            )
        return {
            "host": str(ep_raw["host"]),
            "port": int(ep_raw.get("port") or 3478),
            "vip_type": str(ep_raw.get("vip_type") or "UNKNOWN"),
            "ip4": ep_raw.get("ip4_address"),
            "ip6": ep_raw.get("ip6_address"),
            "route": ep_raw.get("route"),
            "enable_media_to_cosmos": True,
        }

    def fetch_voice_capabilities_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Inspect Cosmos voice readiness + active voice preset (read-only; no call placed)."""
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        trace: dict[str, Any] = {}
        gw = self._connect_gateway(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            timeout=rpc_timeout,
            voice=True,
            op="voice.capabilities",
            trace_meta=trace,
        )
        try:
            try:
                ep_raw = gw.call_json(
                    "voice.calls.media_endpoint",
                    query={"enable_media_to_cosmos": "true"},
                    timeout=min(8.0, max(1.0, deadline - time.monotonic())),
                )
            except GatewayError as exc:
                if exc.status == 429:
                    raise RateLimitError("voice.calls.media_endpoint rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"media_endpoint timeout: {exc}") from exc

            cosmos_enabled = bool(
                isinstance(ep_raw, dict) and ep_raw.get("host") and ep_raw.get("enable_media_to_cosmos")
            )
            endpoint_summary = {
                "host": ep_raw.get("host") if isinstance(ep_raw, dict) else None,
                "port": ep_raw.get("port") if isinstance(ep_raw, dict) else None,
                "vip_type": ep_raw.get("vip_type") if isinstance(ep_raw, dict) else None,
                "ip4": ep_raw.get("ip4_address") if isinstance(ep_raw, dict) else None,
                "ip6": ep_raw.get("ip6_address") if isinstance(ep_raw, dict) else None,
                "route": ep_raw.get("route") if isinstance(ep_raw, dict) else None,
                "enable_media_to_cosmos": cosmos_enabled,
            }
            active_voice: dict[str, Any] | None = None
            rem = deadline - time.monotonic()
            if rem > 1.2:
                try:
                    av = gw.call_json("voice.active_voice", timeout=min(4.0, rem))
                    if isinstance(av, dict):
                        active_voice = {
                            "voice_id": av.get("voice_id"),
                            "voice_name": av.get("voice_name"),
                            "source": av.get("source"),
                        }
                except Exception:
                    active_voice = None
            return {
                "cosmos_enabled": cosmos_enabled,
                "endpoint": endpoint_summary,
                "active_voice": active_voice,
                "wss_route": trace.get("wss_route"),
            }
        finally:
            gw.close()

    def open_and_join_voice_call_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        *,
        offer_info: dict[str, Any],
        remote_call_id: str,
        client_session_id: str,
        isolated_session: bool = True,
        transport_mode: str = "udp+tcp",
        should_cancel: Callable[[], bool] | None = None,
        on_side_session_created: Callable[[str], bool] | None = None,
        on_before_join: Callable[[], bool] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Open a dedicated voice Gateway, optionally start side chat, JOIN Cosmos, and keep GW open."""
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(2.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        trace: dict[str, Any] = {}
        gw = self._connect_gateway(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            timeout=rpc_timeout,
            voice=True,
            op="voice.join",
            trace_meta=trace,
        )
        keep_open = False
        muse_session_id: str | None = None
        try:
            def _check_cancelled() -> None:
                if should_cancel is not None and should_cancel():
                    raise VoiceCallCancelledError("Test call cancelled during setup")

            def _rem_or_timeout(label: str, cap: float | None = None) -> float:
                rem = deadline - time.monotonic()
                if rem <= 0.5:
                    raise GatewayTimeoutError(f"{label} budget exhausted")
                return min(cap, rem) if cap is not None else rem

            _check_cancelled()
            if isolated_session:
                rem_start = _rem_or_timeout("session.start", 10.0)
                try:
                    start_res = gw.call_json(
                        "session.start",
                        body={
                            "method": "/api/session/start",
                            "params": {"origin": "fresh", "lifecycle": "persistent"},
                        },
                        timeout=rem_start,
                    )
                except GatewayError as exc:
                    if exc.status == 429:
                        raise RateLimitError("session.start rate limited") from exc
                    if 400 <= exc.status < 500:
                        raise TransientGatewayError(sanitize_error(str(exc))) from exc
                    raise SessionStartUnknownError(
                        f"session.start failed ambiguously: {sanitize_error(str(exc))}"
                    ) from exc
                except (TimeoutError, Exception) as exc:
                    raise SessionStartUnknownError(
                        f"session.start timeout/error: {sanitize_error(str(exc))}"
                    ) from exc

                muse_session_id = str(
                    (start_res or {}).get("session_id") or (start_res or {}).get("id") or ""
                ).strip()
                if not muse_session_id:
                    raise SessionStartUnknownError("session.start returned no session_id")
                if on_side_session_created is not None and not on_side_session_created(muse_session_id):
                    raise VoiceCallCancelledError("Test call reservation gone after session.start")
                _check_cancelled()
                rem_ren = deadline - time.monotonic()
                if rem_ren > 1.5:
                    try:
                        gw.call_json(
                            "session.rename",
                            body={"session_id": muse_session_id, "title": "[warden-test-call]"},
                            timeout=min(4.0, rem_ren),
                        )
                    except Exception:
                        pass

            _check_cancelled()
            rem_ep = _rem_or_timeout("voice.calls.media_endpoint", 8.0)
            try:
                ep_raw = gw.call_json(
                    "voice.calls.media_endpoint",
                    query={"enable_media_to_cosmos": "true"},
                    timeout=rem_ep,
                )
            except GatewayError as exc:
                if exc.status == 429:
                    raise RateLimitError("voice.calls.media_endpoint rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"media_endpoint timeout: {exc}") from exc

            endpoint = self._normalize_endpoint(ep_raw)

            active_voice: dict[str, Any] | None = None
            rem_av = deadline - time.monotonic()
            if rem_av > 2.5:
                try:
                    av = gw.call_json("voice.active_voice", timeout=min(3.0, rem_av - 1.5))
                    if isinstance(av, dict):
                        active_voice = {
                            "voice_id": av.get("voice_id"),
                            "voice_name": av.get("voice_name"),
                            "source": av.get("source"),
                        }
                except Exception:
                    active_voice = None

            _check_cancelled()
            server_identity = mint_server_identity()
            server_identity["server_ufrag"] = secrets.token_hex(8)
            server_identity["server_ice_pwd"] = base64.b64encode(
                secrets.token_bytes(18)
            ).decode("ascii")
            transaction_id = secrets.randbelow(0x7FFFFFFF) + 1
            join_body = build_join_body(
                offer_info,
                endpoint,
                server_identity,
                call_id=remote_call_id,
                client_session_id=client_session_id,
                transaction_id=transaction_id,
                thread_id=muse_session_id,
                device="app-audio",
            )

            _check_cancelled()
            rem_join = _rem_or_timeout("voice.calls.join", 12.0)
            if on_before_join is not None and not on_before_join():
                raise VoiceCallCancelledError("Test call cancelled before voice.calls.join")

            join_t0 = time.monotonic()
            try:
                answer_raw = gw.call_json(
                    "voice.calls.join",
                    body=join_body,
                    timeout=rem_join,
                )
            except GatewayError as exc:
                join_ms = int((time.monotonic() - join_t0) * 1000)
                if 400 <= exc.status < 500:
                    err_code = self._extract_gateway_error_code(exc.payload)
                    side_deleted = False
                    if muse_session_id:
                        try:
                            rem_del = max(2.0, min(6.0, deadline - time.monotonic()))
                            side_deleted = bool(
                                self.delete_voice_session_on_gw_sync(
                                    gw, muse_session_id, timeout=rem_del
                                )
                            )
                        except Exception:
                            side_deleted = False
                    voice_logger.warning(
                        "voice_join_rejected vm=%s wss_route=%s isolated=%s endpoint_host=%s vip_type=%s status=%d error_code=%s side_deleted=%s join_ms=%d",
                        vm_id,
                        trace.get("wss_route"),
                        isolated_session,
                        endpoint.get("host"),
                        endpoint.get("vip_type"),
                        exc.status,
                        err_code or "none",
                        side_deleted,
                        join_ms,
                    )
                    if exc.status == 429:
                        raise RateLimitError(
                            "voice.calls.join rate limited",
                            join_not_admitted=True,
                            side_session_deleted=side_deleted,
                            wss_route=trace.get("wss_route"),
                        ) from exc
                    raise VoiceJoinRejectedError(
                        f"voice.calls.join rejected: {sanitize_error(str(exc))}",
                        status=exc.status,
                        error_code=err_code,
                        side_session_deleted=side_deleted,
                        wss_route=trace.get("wss_route"),
                    ) from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"voice.calls.join timeout: {exc}") from exc

            join_ms = int((time.monotonic() - join_t0) * 1000)
            voice_logger.info(
                "voice_join_ok vm=%s wss_route=%s isolated=%s endpoint_host=%s vip_type=%s has_ip4=%s has_ip6=%s join_ms=%d",
                vm_id,
                trace.get("wss_route"),
                isolated_session,
                endpoint.get("host"),
                endpoint.get("vip_type"),
                bool(endpoint.get("ip4")),
                bool(endpoint.get("ip6")),
                join_ms,
            )

            started_at = time.time()
            raw_reply_b64 = (
                answer_raw.get("payload_b64") if isinstance(answer_raw, dict) else None
            )
            if not raw_reply_b64:
                raise VoiceProtocolError("voice.calls.join returned no payload_b64")
            header, reply = parse_join_reply(raw_reply_b64)
            answer_sdp = build_answer_sdp(
                offer_info,
                endpoint,
                reply,
                server_identity,
                transport_mode=transport_mode,
            )

            keep_open = True
            return {
                "gw": gw,
                "answer_sdp": answer_sdp,
                "muse_session_id": muse_session_id,
                "endpoint": endpoint,
                "active_voice": active_voice,
                "started_at": started_at,
                "wss_route": trace.get("wss_route"),
                "reply_meta": {
                    "header_status": header["status"],
                    "server_ufrag_updated": bool(reply.get("server_ufrag")),
                    "vip_ip4": reply.get("vip_ip4"),
                    "vip_ip6": reply.get("vip_ip6"),
                    "accepted_client_audio_ssrc": reply.get("accepted_client_audio_ssrc"),
                },
            }
        finally:
            if not keep_open:
                gw.close()

    def ping_voice_gateway_sync(self, gw: Gateway, timeout: float = 5.0) -> bool:
        """Run a lightweight read-only RPC on a held voice Gateway to keep NAT/LB alive."""
        try:
            gw.call_json("chat.unread_count", timeout=timeout)
            return True
        except Exception:
            return False

    def end_voice_call_on_gw_sync(
        self,
        gw: Gateway,
        *,
        remote_call_id: str,
        client_session_id: str,
        started_at: float,
        ended_at: float,
        thread_id: str | None = None,
        timeout: float = 10.0,
    ) -> bool:
        """Send voice.end_call over an open Gateway; returns True on ok or 404 call_not_found."""
        start_dt = dt.datetime.fromtimestamp(started_at, tz=dt.timezone.utc)
        end_dt = max(
            dt.datetime.fromtimestamp(ended_at, tz=dt.timezone.utc),
            start_dt + dt.timedelta(milliseconds=1),
        )
        body: dict[str, Any] = {
            "call_id": remote_call_id,
            "client_session_id": client_session_id,
            "call_started_at": start_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "call_ended_at": end_dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        if thread_id:
            body["thread_id"] = thread_id
        try:
            res = gw.call_json("voice.end_call", body=body, timeout=timeout)
        except GatewayError as exc:
            if self._is_call_missing_error(exc):
                return True
            if exc.status == 429:
                raise RateLimitError("voice.end_call rate limited") from exc
            raise TransientGatewayError(sanitize_error(str(exc))) from exc
        except TimeoutError as exc:
            raise GatewayTimeoutError(f"voice.end_call timeout: {exc}") from exc
        except Exception as exc:
            raise TransientGatewayError(sanitize_error(str(exc))) from exc

        if isinstance(res, dict) and res.get("ok") is True:
            return True
        raise TransientGatewayError("voice.end_call did not return ok=true")

    def end_voice_call_fresh_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        *,
        remote_call_id: str,
        client_session_id: str,
        started_at: float,
        ended_at: float,
        thread_id: str | None = None,
        timeout: float | None = None,
    ) -> bool:
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        gw = self._connect_gateway(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            timeout=rpc_timeout,
            voice=True,
            op="voice.end_call",
        )
        try:
            return self.end_voice_call_on_gw_sync(
                gw,
                remote_call_id=remote_call_id,
                client_session_id=client_session_id,
                started_at=started_at,
                ended_at=ended_at,
                thread_id=thread_id,
                timeout=min(10.0, rpc_timeout),
            )
        finally:
            gw.close()

    def delete_voice_session_on_gw_sync(
        self, gw: Gateway, session_id: str, timeout: float = 10.0
    ) -> bool:
        """Delete an isolated voice side chat without issuing chat.cancel; True if deleted/404."""
        sid = self._require_session_id(session_id)
        try:
            gw.call_json(
                "session.delete",
                body={"method": "/api/session/delete", "session_id": sid},
                timeout=timeout,
            )
            return True
        except GatewayError as exc:
            if self._is_session_missing_error(exc):
                return True
            if self._is_session_active_conflict_error(exc):
                return False
            if exc.status == 429:
                raise RateLimitError("session.delete rate limited") from exc
            raise TransientGatewayError(sanitize_error(str(exc))) from exc
        except TimeoutError as exc:
            raise GatewayTimeoutError(f"session.delete timeout: {exc}") from exc
        except Exception as exc:
            raise TransientGatewayError(sanitize_error(str(exc))) from exc

    def delete_voice_session_fresh_sync(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        session_id: str,
        timeout: float | None = None,
    ) -> bool:
        """Connect fresh Gateway and delete isolated voice side chat with short conflict backoff."""
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        deadline = time.monotonic() + rpc_timeout
        gw = self._connect_gateway(
            cookies,
            vm_id,
            access_token,
            hatch_token,
            timeout=rpc_timeout,
            voice=True,
            op="voice.delete_session",
        )
        try:
            if self.delete_voice_session_on_gw_sync(
                gw, sid, timeout=min(8.0, max(1.0, deadline - time.monotonic()))
            ):
                return True
            for delay in (0.5, 1.2):
                rem = deadline - time.monotonic()
                if rem <= 1.2:
                    break
                time.sleep(min(delay, max(0.0, rem - 1.2)))
                if self.delete_voice_session_on_gw_sync(
                    gw, sid, timeout=min(6.0, max(1.0, deadline - time.monotonic()))
                ):
                    return True
            return False
        finally:
            gw.close()
