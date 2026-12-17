"""Encryption, scrypt password hashing, and log/alert redaction helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import urllib.parse
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32

_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(__Host-hatch_one_tap|hatch_sess|hatch_native_auth_device|hatch_vml|hatch_native_auth_csrf|x-hatch-csrf-token|csrf_token|cookie|authorization|bearer|token|access_token|hatch_token|app_secret)\s*[:=]\s*[^\s;,\"']+"
)
_URL_CREDS_RE = re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


class SecretBox:
    """Symmetric Fernet encryption wrapper for sensitive SQLite columns."""

    def __init__(self, master_key: str) -> None:
        self._fernet = Fernet(master_key.strip().encode("utf-8"))

    def encrypt_str(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt_str(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt stored secret with current master key") from exc

    def encrypt_json(self, data: Any) -> str:
        return self.encrypt_str(json.dumps(data, separators=(",", ":"), ensure_ascii=False))

    def decrypt_json(self, token: str) -> Any:
        return json.loads(self.decrypt_str(token))


def generate_master_key() -> str:
    return Fernet.generate_key().decode("ascii")


def hash_password_scrypt(password: str) -> str:
    if not password:
        raise ValueError("Password must not be empty")
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password_scrypt(password: str, encoded: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, digest_b64 = encoded.strip().split("$", 5)
        if scheme != "scrypt":
            return False
        n, r, p = int(n_s), int(r_s), int(p_s)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_b64.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def redact_url(url: str) -> str:
    """Return scheme + host only, stripping credentials, query params, and token paths."""
    if not url:
        return ""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        if not parts.scheme or not parts.hostname:
            return "<redacted-url>"
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{parts.hostname}{port}/***"
    except Exception:
        return "<redacted-url>"


def sanitize_error(msg: str, max_len: int = 240) -> str:
    """Strip any cookie/token/JWT fragments from error messages before logging or SSE."""
    if not msg:
        return ""
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", msg)
    cleaned = _URL_CREDS_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _SENSITIVE_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned
