"""Thin isolated wrapper around muse.ai HTTPS endpoints + muse_cli.Gateway."""

from __future__ import annotations

import email.utils
import json
import os
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

from curl_cffi import requests as rq
from curl_cffi.requests import WebSocket
from curl_cffi.requests.websockets import WebSocketTimeout
from muse_cli import cli as muse_cli_ops
from muse_cli.gateway import GATEWAY_HOST, Gateway, GatewayError, _hatch_headers
from noise.connection import Keypair, NoiseConnection

from .crypto import sanitize_error


class MuseClientError(RuntimeError):
    """Base error for Muse protocol interactions."""


class CookieExpiredError(MuseClientError):
    """HTTP 401/403 on cookie-authenticated muse.ai endpoints."""


class BearerRejectedError(MuseClientError):
    """HTTP 401/403 on Bearer-authenticated endpoints (cached access_token may be stale)."""


class RateLimitError(MuseClientError):
    """HTTP 429 rate limit with optional Retry-After seconds."""

    def __init__(self, message: str, retry_after_sec: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_sec = retry_after_sec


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


class SessionStartUnknownError(MuseClientError):
    """Outcome of session.start RPC is ambiguous (timeout/reset/5xx/missing-id after send)."""


class SendDeliveryUnknownError(MuseClientError):
    """Outcome of chat.stream RPC is ambiguous (timeout/reset/5xx after send)."""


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


class _ProxiedGateway(Gateway):
    """Gateway subclass routing wss://hatch.metaaivm.com through an explicit proxy URL."""

    def __init__(
        self,
        vm_id: str,
        hatch_token: str,
        proxy_url: str,
        timeout: float = 20.0,
    ) -> None:
        self.vm_id = vm_id
        url = (
            f"wss://{GATEWAY_HOST}/v1/noise?vm_id={vm_id}"
            f"&auth_token={urllib.parse.quote(hatch_token, safe='')}"
        )
        self.ws = WebSocket()
        try:
            self.ws.connect(
                url,
                impersonate="chrome",
                proxy=proxy_url,
                timeout=timeout,
                verify=True,
            )
        except rq.exceptions.Timeout:
            self.close()
            raise TimeoutError("gateway connect timed out") from None
        try:
            noise = NoiseConnection.from_name(b"Noise_XX_25519_AESGCM_SHA256")
            noise.set_as_initiator()
            noise.set_keypair_from_private_bytes(Keypair.STATIC, os.urandom(32))
            noise.start_handshake()
            self.ws.send_bytes(bytes(noise.write_message(b"")), timeout=timeout)
            m2, _ = self.ws.recv(timeout=timeout)
            noise.read_message(bytes(m2))
            self.ws.send_bytes(bytes(noise.write_message(b"")), timeout=timeout)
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


class MuseClient:
    """Stateless per-call wrapper around muse.ai HTTPS + muse_cli.Gateway."""

    def __init__(
        self,
        http_timeout_sec: float = 15.0,
        gateway_timeout_sec: float = 20.0,
        proxy_url: str = "",
        proxy_wss_mode: str = "hybrid",
    ) -> None:
        self.http_timeout_sec = http_timeout_sec
        self.gateway_timeout_sec = gateway_timeout_sec
        self.proxy_url = proxy_url.strip()
        mode = (proxy_wss_mode or "hybrid").strip().lower()
        if mode not in ("always", "hybrid", "direct"):
            raise ValueError(f"Unsupported proxy_wss_mode: {proxy_wss_mode!r}")
        self.proxy_wss_mode = mode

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

    def _post_json(
        self,
        url: str,
        endpoint: str,
        cookies: str,
        access_token: str | None = None,
        json_body: dict[str, Any] | None = None,
        raw_data: bytes | None = None,
        timeout: float | None = None,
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
        try:
            data = resp.json() if resp.text else {}
        except ValueError as exc:
            raise TransientGatewayError(f"{endpoint} returned non-JSON") from exc
        if not isinstance(data, dict):
            raise TransientGatewayError(f"{endpoint} unexpected payload type")
        return resp.status_code, data

    def fetch_access_token(self, cookies: str, timeout: float | None = None) -> str:
        _, data = self._post_json(
            "https://muse.ai/api/auth/check",
            "auth/check",
            cookies=cookies,
            raw_data=b"",
            timeout=timeout,
        )
        token = data.get("access_token")
        if not token:
            raise CookieExpiredError("auth/check missing access_token")
        return str(token)

    def fetch_session_info(self, cookies: str, timeout: float | None = None) -> dict[str, Any]:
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
        self, cookies: str, access_token: str, vm_id: str, timeout: float | None = None
    ) -> str:
        _, data = self._post_json(
            "https://muse.ai/api/hatch/token",
            "hatch/token",
            cookies=cookies,
            access_token=access_token,
            json_body={"vmAddress": f"wss://{vm_id}.metaaivm.com/", "vmName": vm_id},
            timeout=timeout,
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
    ) -> dict[str, Any]:
        # Always pass Bearer access_token in header, matching muse_cli.cli.cmd_wake.
        _, data = self._post_json(
            "https://muse.ai/api/hatch/vm/wake",
            "hatch/vm/wake",
            cookies=cookies,
            access_token=access_token,
            json_body={"vm_id": vm_id, "retry_count": retry_count},
            timeout=timeout,
        )
        return data

    def _open_gateway_once(
        self,
        cookies: str,
        vm_id: str,
        access_token: str,
        hatch_token: str,
        *,
        use_proxy: bool,
        timeout: float | None = None,
    ) -> Gateway:
        effective_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        try:
            if use_proxy and self.proxy_url:
                return _ProxiedGateway(
                    vm_id=vm_id,
                    hatch_token=hatch_token,
                    proxy_url=self.proxy_url,
                    timeout=effective_timeout,
                )
            return Gateway(
                cookies,
                vm_id=vm_id,
                access_token=access_token,
                hatch_token=hatch_token,
            )
        except TimeoutError as exc:
            raise GatewayTimeoutError(f"Gateway connect timeout: {exc}") from exc
        except GatewayError as exc:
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
    ) -> Gateway:
        if not self.proxy_url or self.proxy_wss_mode == "direct":
            return self._open_gateway_once(
                cookies, vm_id, access_token, hatch_token, use_proxy=False, timeout=timeout
            )
        if self.proxy_wss_mode == "always":
            return self._open_gateway_once(
                cookies, vm_id, access_token, hatch_token, use_proxy=True, timeout=timeout
            )
        # hybrid: try direct first (fast/0 proxy bandwidth); fall back to proxy on 401/403 upgrade rejection
        try:
            return self._open_gateway_once(
                cookies, vm_id, access_token, hatch_token, use_proxy=False, timeout=timeout
            )
        except GatewayUpgradeAuthError:
            if not self.proxy_url:
                raise
            return self._open_gateway_once(
                cookies, vm_id, access_token, hatch_token, use_proxy=True, timeout=timeout
            )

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
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            try:
                res = gw.call_json(
                    "chat.history",
                    body={"limit": limit, "session_id": sid},
                    timeout=rpc_timeout,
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
            return sorted(res.get("chat_events", []), key=lambda e: e.get("seq") or 0)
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
        """Delete a scoped side chat via session.delete; strict missing-session is treated as deleted."""
        sid = self._require_session_id(session_id)
        rpc_timeout = self.gateway_timeout_sec if timeout is None else max(1.0, float(timeout))
        gw = self._connect_gateway(
            cookies, vm_id, access_token, hatch_token, timeout=rpc_timeout
        )
        try:
            try:
                gw.call_json(
                    "session.delete",
                    body={"method": "/api/session/delete", "session_id": sid},
                    timeout=rpc_timeout,
                )
            except GatewayError as exc:
                if self._is_session_missing_error(exc):
                    return True
                if exc.status == 429:
                    raise RateLimitError("session.delete rate limited") from exc
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            except TimeoutError as exc:
                raise GatewayTimeoutError(f"session.delete timeout: {exc}") from exc
            except Exception as exc:
                raise TransientGatewayError(sanitize_error(str(exc))) from exc
            return True
        finally:
            gw.close()
