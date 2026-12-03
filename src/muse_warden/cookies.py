"""Multi-format cookie parser and validator requiring a non-empty hatch_sess cookie."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

_MUSE_DOMAINS = {"muse.ai", ".muse.ai"}


class CookieParseError(ValueError):
    """Raised when pasted cookies cannot be parsed or lack hatch_sess."""


@dataclass(frozen=True)
class ParsedCookies:
    cookie_header: str
    fingerprint: str
    cookie_count: int


def _is_muse_domain(domain: str | None) -> bool:
    if not domain:
        return True
    d = str(domain).strip().lower()
    return d in _MUSE_DOMAINS or d.endswith(".muse.ai") and d.count(".") == 1


def _finalize(pairs: list[tuple[str, str]]) -> ParsedCookies:
    dedup: dict[str, str] = {}
    for name, val in pairs:
        k = str(name).strip()
        v = str(val).strip()
        if not k or ";" in k or "=" in k or "\n" in k or "\r" in v:
            continue
        dedup[k] = v

    if not dedup.get("hatch_sess"):
        raise CookieParseError(
            "Cookies must include a non-empty `hatch_sess` value for muse.ai."
        )

    header = "; ".join(f"{k}={v}" for k, v in dedup.items())
    fingerprint = hashlib.sha256(header.encode("utf-8")).hexdigest()[:8]
    return ParsedCookies(
        cookie_header=header,
        fingerprint=fingerprint,
        cookie_count=len(dedup),
    )


def _parse_json_cookies(raw: str) -> list[tuple[str, str]] | None:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None

    if isinstance(data, list):
        pairs: list[tuple[str, str]] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            value = item.get("value")
            if name is None or value is None:
                continue
            if not _is_muse_domain(item.get("domain")):
                continue
            pairs.append((str(name), str(value)))
        return pairs

    if isinstance(data, dict):
        inner = data.get("cookies") if isinstance(data.get("cookies"), dict) else data
        if isinstance(inner, dict):
            return [(str(k), str(v)) for k, v in inner.items() if v is not None]
    return None


def _parse_netscape_jar(text: str) -> list[tuple[str, str]] | None:
    pairs: list[tuple[str, str]] = []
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
                pairs.append((cols[5], cols[6]))
    return pairs if saw_jar_row else None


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


def parse_cookies(raw_text: str) -> ParsedCookies:
    """Parse raw Cookie header, Netscape jar, or Cookie-Editor JSON into canonical header."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise CookieParseError("Cookie input cannot be empty.")

    raw = raw_text.strip()
    if raw[0] in ("{", "["):
        json_pairs = _parse_json_cookies(raw)
        if json_pairs is not None:
            return _finalize(json_pairs)

    jar_pairs = _parse_netscape_jar(raw_text)
    if jar_pairs is not None:
        return _finalize(jar_pairs)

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
        return _finalize([("hatch_sess", raw)])

    header_pairs = _parse_header_string(raw)
    if not header_pairs:
        raise CookieParseError(
            "Could not parse cookies. Paste raw `hatch_sess=...` header, "
            "bare `hatch_sess` value, Netscape cookies.txt, or Cookie-Editor JSON."
        )
    return _finalize(header_pairs)
