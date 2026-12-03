import pytest
from pydantic import ValidationError

from muse_warden.config import Settings
from muse_warden.crypto import (
    SecretBox,
    generate_master_key,
    hash_password_scrypt,
    redact_url,
    sanitize_error,
    verify_password_scrypt,
)


def test_fail_fast_missing_or_invalid_master_key(monkeypatch):
    monkeypatch.setenv("WARDEN_AUTH_MODE", "none")
    monkeypatch.delenv("WARDEN_MASTER_KEY", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    monkeypatch.setenv("WARDEN_MASTER_KEY", "not-a-valid-fernet-key")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_fail_closed_default_cf_access(monkeypatch):
    key = generate_master_key()
    monkeypatch.setenv("WARDEN_MASTER_KEY", key)
    monkeypatch.delenv("WARDEN_AUTH_MODE", raising=False)
    monkeypatch.delenv("CF_ACCESS_TEAM_DOMAIN", raising=False)
    monkeypatch.delenv("CF_ACCESS_AUD", raising=False)
    monkeypatch.delenv("CF_ACCESS_ALLOWED_EMAILS", raising=False)

    # Default auth mode must be cf_access and fail if CF settings are missing
    with pytest.raises(ValidationError):
        Settings(_env_file=None)

    monkeypatch.setenv("CF_ACCESS_TEAM_DOMAIN", "https://myteam.cloudflareaccess.com/")
    monkeypatch.setenv("CF_ACCESS_AUD", "aud-123")
    monkeypatch.setenv("CF_ACCESS_ALLOWED_EMAILS", "Admin@Example.com, other@test.com")
    cfg = Settings(_env_file=None)
    assert cfg.warden_auth_mode == "cf_access"
    assert cfg.cf_access_team_domain == "myteam.cloudflareaccess.com"
    assert cfg.allowed_emails == {"admin@example.com", "other@test.com"}
    assert cfg.warden_cb_min_accounts == 25
    assert cfg.warden_waking_retry_delay_sec == 8
    assert cfg.warden_waking_max_retries == 8


def test_secret_box_and_scrypt_and_redaction():
    key = generate_master_key()
    box = SecretBox(key)
    enc = box.encrypt_json({"cookies": "hatch_sess=supersecret"})
    assert "supersecret" not in enc
    assert box.decrypt_json(enc)["cookies"] == "hatch_sess=supersecret"

    pw_hash = hash_password_scrypt("MyStr0ngPass!")
    assert pw_hash.startswith("scrypt$")
    assert verify_password_scrypt("MyStr0ngPass!", pw_hash) is True
    assert verify_password_scrypt("wrong", pw_hash) is False

    assert redact_url("https://open.larksuite.com/open-apis/bot/v2/hook/secret-token-123") == "https://open.larksuite.com/***"
    assert "secret999" not in sanitize_error("auth failed Cookie: hatch_sess=secret999 Bearer tok123")
