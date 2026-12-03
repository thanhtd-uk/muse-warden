"""Fail-closed admin authentication middleware (cf_access | basic | none) with route separation."""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import time
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import jwt
from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware

from .config import Settings
from .crypto import verify_password_scrypt

JwksFetcher = Callable[[str], Awaitable[dict[str, Any]]]


async def default_jwks_fetcher(certs_url: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(certs_url)
        resp.raise_for_status()
        return resp.json()


class CfAccessVerifier:
    """Verifies Cloudflare Access JWTs with cached JWKS and kid-rotation refresh."""

    def __init__(
        self,
        team_domain: str,
        audience: str,
        allowed_emails: set[str],
        jwks_ttl_sec: int = 10800,
        jwks_fetcher: JwksFetcher | None = None,
    ) -> None:
        self.team_domain = team_domain
        self.issuer = f"https://{team_domain}"
        self.certs_url = f"https://{team_domain}/cdn-cgi/access/certs"
        self.audience = audience
        self.allowed_emails = {e.lower() for e in allowed_emails}
        self.jwks_ttl_sec = jwks_ttl_sec
        self._fetcher = jwks_fetcher or default_jwks_fetcher
        self._keys_by_kid: dict[str, Any] = {}
        self._fetched_at = 0.0
        self._lock = asyncio.Lock()

    async def _load_jwks(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not force and self._keys_by_kid and (now - self._fetched_at) < self.jwks_ttl_sec:
            return self._keys_by_kid
        async with self._lock:
            now = time.monotonic()
            if not force and self._keys_by_kid and (now - self._fetched_at) < self.jwks_ttl_sec:
                return self._keys_by_kid
            doc = await self._fetcher(self.certs_url)
            keys: dict[str, Any] = {}
            for jwk_obj in doc.get("keys", []):
                kid = jwk_obj.get("kid")
                if not kid:
                    continue
                keys[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk_obj))
            if not keys:
                raise ValueError("Cloudflare Access JWKS contained no usable keys")
            self._keys_by_kid = keys
            self._fetched_at = time.monotonic()
            return self._keys_by_kid

    async def verify_token(self, token: str) -> str:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if not kid:
            raise ValueError("Missing kid in Cloudflare Access JWT")

        keys = await self._load_jwks(force=False)
        public_key = keys.get(kid)
        if public_key is None:
            # Key may have rotated: force a single refresh before rejecting
            keys = await self._load_jwks(force=True)
            public_key = keys.get(kid)
        if public_key is None:
            raise ValueError("Unknown signing key id")

        claims = jwt.decode(
            token,
            key=public_key,
            algorithms=["RS256"],
            audience=self.audience,
            issuer=self.issuer,
            options={"require": ["exp", "aud", "iss"]},
        )
        email = str(claims.get("email") or "").strip().lower()
        if not email or email not in self.allowed_emails:
            raise PermissionError("Access email not in allowlist")
        return email


class BasicAuthRateLimiter:
    """In-memory per-IP brute-force lockout for backup basic auth."""

    def __init__(self, max_attempts: int = 5, lockout_sec: int = 300) -> None:
        self.max_attempts = max_attempts
        self.lockout_sec = lockout_sec
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}

    def is_locked(self, client_ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        until = self._locked_until.get(client_ip)
        if until is None:
            return False
        if now >= until:
            self._locked_until.pop(client_ip, None)
            self._failures.pop(client_ip, None)
            return False
        return True

    def record_failure(self, client_ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        q = self._failures.setdefault(client_ip, deque())
        cutoff = now - self.lockout_sec
        while q and q[0] < cutoff:
            q.popleft()
        q.append(now)
        if len(q) >= self.max_attempts:
            self._locked_until[client_ip] = now + self.lockout_sec
            return True
        return False

    def clear(self, client_ip: str) -> None:
        self._failures.pop(client_ip, None)
        self._locked_until.pop(client_ip, None)


class AdminAuthMiddleware(BaseHTTPMiddleware):
    """Separates /healthz, /channels/* (/lark/*), and Admin routes (/ + /api/*)."""

    def __init__(
        self,
        app: Any,
        settings: Settings,
        jwks_fetcher: JwksFetcher | None = None,
    ) -> None:
        super().__init__(app)
        self.settings = settings
        self.mode = settings.warden_auth_mode
        self.cf_verifier = (
            CfAccessVerifier(
                team_domain=settings.cf_access_team_domain,
                audience=settings.cf_access_aud,
                allowed_emails=settings.allowed_emails,
                jwks_ttl_sec=settings.cf_access_jwks_ttl_sec,
                jwks_fetcher=jwks_fetcher,
            )
            if self.mode == "cf_access"
            else None
        )
        self.basic_limiter = (
            BasicAuthRateLimiter(
                max_attempts=settings.warden_basic_max_attempts,
                lockout_sec=settings.warden_basic_lockout_sec,
            )
            if self.mode == "basic"
            else None
        )

    @staticmethod
    def _is_public_or_channel_route(path: str) -> bool:
        if path == "/healthz":
            return True
        if path.startswith("/channels/") or path == "/channels":
            return True
        if path.startswith("/lark/") or path == "/lark":
            return True
        return False

    @staticmethod
    def _unauthorized(request: Request, detail: str, basic_challenge: bool = False) -> Response:
        headers = {"WWW-Authenticate": 'Basic realm="muse-warden"'} if basic_challenge else {}
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": detail}, status_code=401, headers=headers)
        return PlainTextResponse(detail, status_code=401, headers=headers)

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        if self._is_public_or_channel_route(path):
            return await call_next(request)

        if self.mode == "none":
            return await call_next(request)

        if self.mode == "cf_access":
            assert self.cf_verifier is not None
            token = request.headers.get("Cf-Access-Jwt-Assertion", "").strip()
            if not token:
                return self._unauthorized(request, "Missing Cloudflare Access token")
            try:
                email = await self.cf_verifier.verify_token(token)
                request.state.admin_user = email
            except PermissionError as exc:
                return JSONResponse({"detail": str(exc)}, status_code=403)
            except Exception:
                return self._unauthorized(request, "Invalid Cloudflare Access token")
            return await call_next(request)

        if self.mode == "basic":
            assert self.basic_limiter is not None
            client_ip = request.client.host if request.client else "unknown"
            if self.basic_limiter.is_locked(client_ip):
                return JSONResponse(
                    {"detail": "Too many failed login attempts. Try again later."},
                    status_code=429,
                )
            auth_hdr = request.headers.get("Authorization", "")
            if not auth_hdr.startswith("Basic "):
                return self._unauthorized(
                    request, "Authentication required", basic_challenge=True
                )
            try:
                raw = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
                user, password = raw.split(":", 1)
            except Exception:
                self.basic_limiter.record_failure(client_ip)
                return self._unauthorized(
                    request, "Invalid credentials", basic_challenge=True
                )
            user_ok = hmac.compare_digest(user, self.settings.warden_basic_user)
            pass_ok = verify_password_scrypt(
                password, self.settings.warden_basic_password_hash
            )
            if not (user_ok and pass_ok):
                locked = self.basic_limiter.record_failure(client_ip)
                if locked:
                    return JSONResponse(
                        {"detail": "Too many failed login attempts. Try again later."},
                        status_code=429,
                    )
                return self._unauthorized(
                    request, "Invalid credentials", basic_challenge=True
                )
            self.basic_limiter.clear(client_ip)
            request.state.admin_user = user
            return await call_next(request)

        return JSONResponse({"detail": "Unsupported auth mode"}, status_code=500)
