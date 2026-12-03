import base64
import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from muse_warden.auth import AdminAuthMiddleware
from muse_warden.config import Settings
from muse_warden.crypto import generate_master_key, hash_password_scrypt


def _gen_rsa_jwk(kid: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["use"] = "sig"
    pub_jwk["alg"] = "RS256"
    return priv, pub_jwk


def _make_app(settings: Settings, jwks_fetcher=None):
    app = FastAPI()
    app.add_middleware(AdminAuthMiddleware, settings=settings, jwks_fetcher=jwks_fetcher)

    @app.get("/healthz")
    def healthz():
        return PlainTextResponse("ok")

    @app.get("/api/ping")
    def api_ping():
        return {"ok": True}

    @app.post("/channels/demo/webhook")
    def channel_hook():
        return {"accepted": True}

    @app.post("/lark/acc-01/events")
    def lark_hook():
        return {"accepted": True}

    return app


def test_cf_access_jwt_jwks_cache_and_kid_rotation(tmp_path):
    priv1, jwk1 = _gen_rsa_jwk("kid-1")
    priv2, jwk2 = _gen_rsa_jwk("kid-2")
    fetch_calls = []

    async def fake_fetcher(url: str):
        fetch_calls.append(url)
        if len(fetch_calls) == 1:
            return {"keys": [jwk1]}
        return {"keys": [jwk1, jwk2]}

    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=generate_master_key(),
        WARDEN_DB_PATH=str(tmp_path / "w.db"),
        WARDEN_AUTH_MODE="cf_access",
        CF_ACCESS_TEAM_DOMAIN="team.cloudflareaccess.com",
        CF_ACCESS_AUD="aud-xyz",
        CF_ACCESS_ALLOWED_EMAILS="owner@example.com",
    )
    client = TestClient(_make_app(settings, jwks_fetcher=fake_fetcher))

    # /healthz and /channels/* & /lark/* bypass admin auth
    assert client.get("/healthz").text == "ok"
    assert client.post("/channels/demo/webhook").status_code == 200
    assert client.post("/lark/acc-01/events").status_code == 200

    # Missing header -> 401
    assert client.get("/api/ping").status_code == 401

    now = int(time.time())
    tok_ok = jwt.encode(
        {
            "aud": "aud-xyz",
            "iss": "https://team.cloudflareaccess.com",
            "email": "owner@example.com",
            "exp": now + 300,
        },
        priv1,
        algorithm="RS256",
        headers={"kid": "kid-1"},
    )
    assert client.get("/api/ping", headers={"Cf-Access-Jwt-Assertion": tok_ok}).status_code == 200
    assert client.get("/api/ping", headers={"Cf-Access-Jwt-Assertion": tok_ok}).status_code == 200
    # Cached JWKS: still only 1 fetch
    assert len(fetch_calls) == 1

    # Unauthorized email -> 403
    tok_bad_email = jwt.encode(
        {
            "aud": "aud-xyz",
            "iss": "https://team.cloudflareaccess.com",
            "email": "intruder@example.com",
            "exp": now + 300,
        },
        priv1,
        algorithm="RS256",
        headers={"kid": "kid-1"},
    )
    assert client.get("/api/ping", headers={"Cf-Access-Jwt-Assertion": tok_bad_email}).status_code == 403

    # Unknown kid triggers exactly 1 JWKS refresh and succeeds with kid-2
    tok_rotated = jwt.encode(
        {
            "aud": "aud-xyz",
            "iss": "https://team.cloudflareaccess.com",
            "email": "owner@example.com",
            "exp": now + 300,
        },
        priv2,
        algorithm="RS256",
        headers={"kid": "kid-2"},
    )
    assert client.get("/api/ping", headers={"Cf-Access-Jwt-Assertion": tok_rotated}).status_code == 200
    assert len(fetch_calls) == 2


def test_basic_auth_scrypt_and_lockout(tmp_path):
    settings = Settings(
        _env_file=None,
        WARDEN_MASTER_KEY=generate_master_key(),
        WARDEN_DB_PATH=str(tmp_path / "w.db"),
        WARDEN_AUTH_MODE="basic",
        WARDEN_BASIC_USER="admin",
        WARDEN_BASIC_PASSWORD_HASH=hash_password_scrypt("s3cret!"),
        WARDEN_BASIC_MAX_ATTEMPTS=2,
        WARDEN_BASIC_LOCKOUT_SEC=60,
    )
    client = TestClient(_make_app(settings))

    good = "Basic " + base64.b64encode(b"admin:s3cret!").decode()
    bad = "Basic " + base64.b64encode(b"admin:wrong").decode()

    assert client.get("/api/ping").status_code == 401
    assert client.get("/api/ping", headers={"Authorization": good}).status_code == 200

    # 2 failures -> lockout 429
    assert client.get("/api/ping", headers={"Authorization": bad}).status_code == 401
    assert client.get("/api/ping", headers={"Authorization": bad}).status_code == 429
    assert client.get("/api/ping", headers={"Authorization": good}).status_code == 429
