"""Multi-format cookie parser, expiry tracker, ordered Set-Cookie merger, and One-Tap helpers."""

from __future__ import annotations

import email.utils
import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

_MUSE_DOMAINS = {"muse.ai", ".muse.ai"}

SESS_COOKIE = "hatch_sess"
ONE_TAP_COOKIE = "__Host-hatch_one_tap"
DEVICE_COOKIE = "hatch_native_auth_device"
VML_COOKIE = "hatch_vml"

# Native One-Tap proactive renewal thresholds:
# - hatch_sess / device: renew when <15d remain
# - __Host-hatch_one_tap (90d): renew when <30d remain
# - age trigger: renew every 5d (120h) proactively, well before observed 7d (168h) admission cliff
SESS_RENEW_THRESHOLD_SEC = 15 * 86400
DEVICE_RENEW_THRESHOLD_SEC = 15 * 86400
ONETAP_RENEW_THRESHOLD_SEC = 30 * 86400
PROACTIVE_ONETAP_AGE_SEC = 5 * 86400

# Short-lived login handshake cookies that should never persist in DB
EPHEMERAL_AUTH_COOKIES = frozenset(
    {
        "hatch_native_auth_csrf",
        "hatch_native_auth_state",
        "hatch_native_auth_temp",
        "hatch_native_auth_save_login",
        "hatch_native_auth_provider_sso",
        "hatch_native_auth_provider_disclosure",
        "hatch_native_auth_provider_completion",
        "oauth_csrf_token",
        "hatch_post_login_oauth_url",
    }
)


class CookieParseError(ValueError):
    """Raised when pasted cookies cannot be parsed or lack hatch_sess."""


@dataclass(frozen=True)
class ParsedCookies:
    cookie_header: str
    fingerprint: str
    cookie_count: int
    cookies: dict[str, str] = field(default_factory=dict)
    cookies_exp: dict[str, int] = field(default_factory=dict)
    has_one_tap: bool = False
    has_device_cookie: bool = False
    has_vml: bool = False


def _to_pos_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        iv = int(float(val))
    except (TypeError, ValueError):
        return None
    return iv if iv > 0 else None


def _is_muse_domain(domain: str | None) -> bool:
    if not domain:
        return True
    d = str(domain).strip().lower()
    return d in _MUSE_DOMAINS or (d.endswith(".muse.ai") and d.count(".") == 1)


def clean_auth_cookies(
    cookies: Mapping[str, Any] | None,
    cookies_exp: Mapping[str, Any] | None = None,
) -> tuple[dict[str, str], dict[str, int]]:
    """Sanitize cookie dict and expiry map, stripping ephemeral handshake cookies."""
    cleaned: dict[str, str] = {}
    for name, val in (cookies or {}).items():
        if val is None:
            continue
        k = str(name).strip()
        v = str(val).strip()
        if (
            not k
            or not v
            or k in EPHEMERAL_AUTH_COOKIES
            or ";" in k
            or "=" in k
            or "\n" in k
            or "\r" in k
            or "\n" in v
            or "\r" in v
        ):
            continue
        cleaned[k] = v

    exp_clean: dict[str, int] = {}
    for name, raw_ts in (cookies_exp or {}).items():
        k = str(name).strip()
        if k not in cleaned or k in EPHEMERAL_AUTH_COOKIES:
            continue
        ts = _to_pos_int(raw_ts)
        if ts is not None:
            exp_clean[k] = ts

    return cleaned, exp_clean


def finalize_cookie_dict(
    cookies: Mapping[str, Any],
    cookies_exp: Mapping[str, Any] | None = None,
) -> ParsedCookies:
    dedup, exp_clean = clean_auth_cookies(cookies, cookies_exp)
    if not dedup.get(SESS_COOKIE):
        raise CookieParseError(
            "Cookies must include a non-empty `hatch_sess` value for muse.ai."
        )

    header = "; ".join(f"{k}={v}" for k, v in dedup.items())
    fingerprint = hashlib.sha256(header.encode("utf-8")).hexdigest()[:8]
    return ParsedCookies(
        cookie_header=header,
        fingerprint=fingerprint,
        cookie_count=len(dedup),
        cookies=dedup,
        cookies_exp=exp_clean,
        has_one_tap=bool(dedup.get(ONE_TAP_COOKIE)),
        has_device_cookie=bool(dedup.get(DEVICE_COOKIE)),
        has_vml=bool(dedup.get(VML_COOKIE)),
    )


def cookie_meta_from_parsed(parsed: ParsedCookies) -> dict[str, Any]:
    return {
        "cookie_count": parsed.cookie_count,
        "has_one_tap": parsed.has_one_tap,
        "has_device_cookie": parsed.has_device_cookie,
        "has_vml": parsed.has_vml,
    }


def _finalize(
    pairs: list[tuple[str, str]],
    exp_map: dict[str, int] | None = None,
) -> ParsedCookies:
    dedup: dict[str, str] = {}
    for name, val in pairs:
        k = str(name).strip()
        v = str(val).strip()
        if not k or ";" in k or "=" in k or "\n" in k or "\r" in k or "\n" in v or "\r" in v:
            continue
        dedup[k] = v
    return finalize_cookie_dict(dedup, exp_map)


def _parse_json_cookies(
    raw: str,
) -> tuple[list[tuple[str, str]], dict[str, int]] | None:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None

    if isinstance(data, list):
        pairs: list[tuple[str, str]] = []
        exp_map: dict[str, int] = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            value = item.get("value")
            if name is None or value is None:
                continue
            if not _is_muse_domain(item.get("domain")):
                continue
            k = str(name).strip()
            pairs.append((k, str(value)))
            ts = _to_pos_int(item.get("expirationDate")) or _to_pos_int(item.get("expires"))
            if ts is not None:
                exp_map[k] = ts
        return pairs, exp_map

    if isinstance(data, dict):
        if isinstance(data.get("cookies"), dict):
            inner = data["cookies"]
            raw_exp = (
                data.get("expires")
                if isinstance(data.get("expires"), dict)
                else data.get("cookies_exp")
                if isinstance(data.get("cookies_exp"), dict)
                else {}
            )
            pairs = [(str(k), str(v)) for k, v in inner.items() if v is not None]
            exp_map = {}
            for k, v in raw_exp.items():
                ts = _to_pos_int(v)
                if ts is not None:
                    exp_map[str(k).strip()] = ts
            return pairs, exp_map
        pairs = [
            (str(k), str(v))
            for k, v in data.items()
            if v is not None and not isinstance(v, (dict, list))
        ]
        return pairs, {}
    return None


def _parse_netscape_jar(
    text: str,
) -> tuple[list[tuple[str, str]], dict[str, int]] | None:
    pairs: list[tuple[str, str]] = []
    exp_map: dict[str, int] = {}
    saw_jar_row = False
    for line in text.splitlines():
        cleaned = line.removeprefix("#HttpOnly_")
        stripped = cleaned.strip()
        if not stripped or stripped.startswith("#"):
            continue
        cols = cleaned.split("\t")
        if len(cols) >= 7:
            saw_jar_row = True
            if _is_muse_domain(cols[0]):
                k = cols[5].strip()
                pairs.append((k, cols[6]))
                ts = _to_pos_int(cols[4])
                if ts is not None:
                    exp_map[k] = ts
    return (pairs, exp_map) if saw_jar_row else None


def _parse_header_string(raw: str) -> list[tuple[str, str]]:
    text = raw.strip()
    if text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()
    # Allow multi-line pasted header lines if user copied across wrapped lines
    joined = " ".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    pairs: list[tuple[str, str]] = []
    for part in joined.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        pairs.append((name.strip(), value.strip()))
    return pairs


def split_labeled_cookie_input(raw_text: str) -> tuple[str | None, str]:
    """Split an optional single-line `Label | <cookies>` or `Label\\t<cookies>` prefix safely."""
    if not isinstance(raw_text, str):
        return None, ""
    s = raw_text.strip()
    if not s or s[0] in ("{", "[", "#") or "\n" in s or "\r" in s:
        return None, raw_text
    for sep in ("|", "\t"):
        if sep not in s:
            continue
        if sep == "\t" and s.count("\t") != 1:
            continue
        left, right = s.split(sep, 1)
        left_s = left.strip()
        right_s = right.strip()
        if left_s and right_s and "=" not in left_s and ";" not in left_s:
            return left_s, right_s
    return None, raw_text


def parse_cookies(raw_text: str) -> ParsedCookies:
    """Parse raw Cookie header, Netscape jar, Extension JSON, or Cookie-Editor JSON."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise CookieParseError("Cookie input cannot be empty.")

    _, body = split_labeled_cookie_input(raw_text)
    raw = body.strip()
    if raw[0] in ("{", "["):
        parsed_json = _parse_json_cookies(raw)
        if parsed_json is not None:
            return _finalize(parsed_json[0], parsed_json[1])

    parsed_jar = _parse_netscape_jar(body)
    if parsed_jar is not None:
        return _finalize(parsed_jar[0], parsed_jar[1])

    # Accept bare Muse hatch_sess token value directly (e.g. "<uuid>.v1%3A...")
    if (
        "\n" not in raw
        and ";" not in raw
        and "\t" not in raw
        and not any(ch.isspace() for ch in raw)
        and not raw.lower().startswith("hatch_sess=")
        and ".v1" in raw
        and len(raw) >= 20
    ):
        return _finalize([(SESS_COOKIE, raw)])

    header_pairs = _parse_header_string(raw)
    if not header_pairs:
        raise CookieParseError(
            "Could not parse cookies. Paste raw `hatch_sess=...` header, "
            "bare `hatch_sess` value, Netscape cookies.txt, or Cookie-Editor/Extension JSON."
        )
    return _finalize(header_pairs)


def apply_set_cookie_headers(
    cur_cookies: dict[str, str],
    cur_exp: dict[str, int],
    raw_set_cookies: Sequence[str],
    *,
    ignore_deletions: bool = False,
    allow_ephemeral: bool = False,
    now_ts: int | None = None,
) -> bool:
    """Apply ordered raw Set-Cookie headers onto cur_cookies and cur_exp in place.

    Uses a deterministic RFC-6265 single-header parser (splitting on ';') so commas inside
    Expires dates and special token characters never fail like http.cookies.SimpleCookie.
    Returns True if any non-ephemeral cookie value changed or expiry advanced >= 60s.
    """
    now = int(time.time() if now_ts is None else now_ts)
    changed = False

    for raw_header in raw_set_cookies:
        if not raw_header or not isinstance(raw_header, str):
            continue
        segments = [seg.strip() for seg in raw_header.split(";") if seg.strip()]
        if not segments or "=" not in segments[0]:
            continue
        name, val = segments[0].split("=", 1)
        name = name.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        if not name or ";" in name or "\n" in name or "\r" in name or "\n" in val or "\r" in val:
            continue

        domain: str | None = None
        max_age: int | None = None
        expires_ts: int | None = None

        for attr in segments[1:]:
            if "=" not in attr:
                continue
            ak, av = attr.split("=", 1)
            ak_low = ak.strip().lower()
            av_clean = av.strip()
            if ak_low == "domain":
                domain = av_clean
            elif ak_low == "max-age":
                try:
                    max_age = int(av_clean)
                except ValueError:
                    pass
            elif ak_low == "expires":
                try:
                    dt_val = email.utils.parsedate_to_datetime(av_clean)
                    expires_ts = int(dt_val.timestamp())
                except Exception:
                    pass

        if domain is not None and not _is_muse_domain(domain):
            continue

        is_delete = (
            val == ""
            or (max_age is not None and max_age <= 0)
            or (max_age is None and expires_ts is not None and expires_ts <= now)
        )
        if is_delete:
            if not ignore_deletions:
                existed = name in cur_cookies
                cur_cookies.pop(name, None)
                cur_exp.pop(name, None)
                if existed and name not in EPHEMERAL_AUTH_COOKIES:
                    changed = True
            continue

        if not allow_ephemeral and name in EPHEMERAL_AUTH_COOKIES:
            continue

        prev_val = cur_cookies.get(name)
        cur_cookies[name] = val
        if prev_val != val and name not in EPHEMERAL_AUTH_COOKIES:
            changed = True

        new_exp: int | None = None
        if max_age is not None and max_age > 0:
            new_exp = now + max_age
        elif expires_ts is not None and expires_ts > now:
            new_exp = expires_ts

        if new_exp is not None:
            prev_exp = cur_exp.get(name)
            cur_exp[name] = new_exp
            if name not in EPHEMERAL_AUTH_COOKIES and (
                prev_exp is None or new_exp - prev_exp >= 60
            ):
                changed = True

    return changed


def is_one_tap_ready(
    cookies_meta: Mapping[str, Any] | None,
    cookies_exp: Mapping[str, Any] | None = None,
    now: float | None = None,
) -> bool:
    if not (cookies_meta or {}).get("has_one_tap"):
        return False
    now_ts = int(time.time() if now is None else now)
    ot_exp = _to_pos_int((cookies_exp or {}).get(ONE_TAP_COOKIE))
    if ot_exp is not None and ot_exp <= now_ts:
        return False
    return True


def needs_one_tap_renewal(
    cookies: Mapping[str, str] | None,
    cookies_exp: Mapping[str, Any] | None = None,
    *,
    last_mint_at: float | None = None,
    now: float | None = None,
) -> bool:
    """Return True when account has valid __Host-hatch_one_tap and should proactively renew."""
    ck = cookies or {}
    if not ck.get(ONE_TAP_COOKIE):
        return False
    ce = cookies_exp or {}
    now_ts = int(time.time() if now is None else now)

    ot_exp = _to_pos_int(ce.get(ONE_TAP_COOKIE))
    if ot_exp is not None and ot_exp <= now_ts:
        return False

    if not ck.get(SESS_COOKIE):
        return True

    sess_exp = _to_pos_int(ce.get(SESS_COOKIE))
    if sess_exp is not None and (sess_exp - now_ts) < SESS_RENEW_THRESHOLD_SEC:
        return True

    dev_exp = _to_pos_int(ce.get(DEVICE_COOKIE))
    if ck.get(DEVICE_COOKIE) and dev_exp is not None and (dev_exp - now_ts) < DEVICE_RENEW_THRESHOLD_SEC:
        return True

    if ot_exp is not None and (ot_exp - now_ts) < ONETAP_RENEW_THRESHOLD_SEC:
        return True

    if last_mint_at is not None and (now_ts - float(last_mint_at)) >= PROACTIVE_ONETAP_AGE_SEC:
        return True

    return False
