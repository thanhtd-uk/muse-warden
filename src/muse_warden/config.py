"""Configuration settings with fail-fast master key and fail-closed auth validation."""

from __future__ import annotations

from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Security / Encryption (FAIL-FAST: never auto-generate!)
    warden_master_key: str = Field(default="", alias="WARDEN_MASTER_KEY")

    # Storage & Server
    warden_db_path: str = Field(default="/data/warden.db", alias="WARDEN_DB_PATH")
    warden_host: str = Field(default="0.0.0.0", alias="WARDEN_HOST")
    warden_port: int = Field(default=8080, alias="WARDEN_PORT", ge=1, le=65535)

    # Admin Authentication (FAIL-CLOSED default: cf_access)
    warden_auth_mode: Literal["cf_access", "basic", "none"] = Field(
        default="cf_access", alias="WARDEN_AUTH_MODE"
    )
    cf_access_team_domain: str = Field(default="", alias="CF_ACCESS_TEAM_DOMAIN")
    cf_access_aud: str = Field(default="", alias="CF_ACCESS_AUD")
    cf_access_allowed_emails: str = Field(default="", alias="CF_ACCESS_ALLOWED_EMAILS")
    cf_access_jwks_ttl_sec: int = Field(
        default=10800, alias="CF_ACCESS_JWKS_TTL_SEC", ge=3600, le=21600
    )

    warden_basic_user: str = Field(default="", alias="WARDEN_BASIC_USER")
    warden_basic_password_hash: str = Field(
        default="", alias="WARDEN_BASIC_PASSWORD_HASH"
    )
    warden_basic_max_attempts: int = Field(
        default=5, alias="WARDEN_BASIC_MAX_ATTEMPTS", ge=1, le=20
    )
    warden_basic_lockout_sec: int = Field(
        default=300, alias="WARDEN_BASIC_LOCKOUT_SEC", ge=30, le=3600
    )

    # Optional outbound proxy for curl_cffi sessions
    warden_proxy_url: str = Field(default="", alias="WARDEN_PROXY_URL")
    warden_proxy_wss_mode: Literal["always", "hybrid", "direct"] = Field(
        default="hybrid", alias="WARDEN_PROXY_WSS_MODE"
    )
    warden_voice_proxy_wss_mode: Literal["always", "hybrid", "direct", "inherit"] = Field(
        default="always", alias="WARDEN_VOICE_PROXY_WSS_MODE"
    )

    # Concurrency & Scheduling (tuned for Oracle ARM 2 OCPU / 6GB RAM)
    warden_default_interval_sec: int = Field(
        default=600, alias="WARDEN_DEFAULT_INTERVAL_SEC", ge=60, le=86400
    )
    warden_jitter_ratio: float = Field(
        default=0.15, alias="WARDEN_JITTER_RATIO", ge=0.0, le=0.5
    )
    warden_thread_pool_workers: int = Field(
        default=6, alias="WARDEN_THREAD_POOL_WORKERS", ge=1, le=8
    )
    warden_bg_concurrency: int = Field(
        default=3, alias="WARDEN_BG_CONCURRENCY", ge=1, le=6
    )
    warden_interactive_concurrency: int = Field(
        default=3, alias="WARDEN_INTERACTIVE_CONCURRENCY", ge=1, le=8
    )

    # Timeouts & Retry Policy
    warden_http_timeout_sec: float = Field(
        default=15.0, alias="WARDEN_HTTP_TIMEOUT_SEC", ge=3.0, le=60.0
    )
    warden_gateway_timeout_sec: float = Field(
        default=20.0, alias="WARDEN_GATEWAY_TIMEOUT_SEC", ge=5.0, le=60.0
    )
    warden_waking_retry_delay_sec: int = Field(
        default=8, alias="WARDEN_WAKING_RETRY_DELAY_SEC", ge=2, le=120
    )
    warden_waking_max_retries: int = Field(
        default=8, alias="WARDEN_WAKING_MAX_RETRIES", ge=1, le=15
    )
    warden_error_slow_retry_sec: int = Field(
        default=3600, alias="WARDEN_ERROR_SLOW_RETRY_SEC", ge=300, le=86400
    )

    # Global Circuit Breaker (default min 25 accounts)
    warden_cb_min_accounts: int = Field(
        default=25, alias="WARDEN_CB_MIN_ACCOUNTS", ge=1, le=500
    )
    warden_cb_failure_ratio: float = Field(
        default=0.5, alias="WARDEN_CB_FAILURE_RATIO", gt=0.0, le=1.0
    )
    warden_cb_window_sec: int = Field(
        default=300, alias="WARDEN_CB_WINDOW_SEC", ge=30, le=3600
    )
    warden_cb_cooldown_sec: int = Field(
        default=300, alias="WARDEN_CB_COOLDOWN_SEC", ge=30, le=3600
    )

    # Wake All job pacing
    warden_wake_all_target_duration_sec: int = Field(
        default=180, alias="WARDEN_WAKE_ALL_TARGET_DURATION_SEC", ge=0, le=900
    )

    # Ephemeral Test Chat
    warden_test_chat_idle_ttl_sec: int = Field(
        default=900, alias="WARDEN_TEST_CHAT_IDLE_TTL_SEC", ge=60, le=7200
    )
    warden_test_chat_send_budget_sec: float = Field(
        default=60.0, alias="WARDEN_TEST_CHAT_SEND_BUDGET_SEC", ge=15.0, le=90.0
    )

    # Ephemeral Test Call (Cosmos WebRTC)
    warden_test_call_heartbeat_interval_sec: int = Field(
        default=20, alias="WARDEN_TEST_CALL_HEARTBEAT_INTERVAL_SEC", ge=5, le=60
    )
    warden_test_call_heartbeat_ttl_sec: int = Field(
        default=180, alias="WARDEN_TEST_CALL_HEARTBEAT_TTL_SEC", ge=45, le=600
    )
    warden_test_call_max_duration_sec: int = Field(
        default=1800, alias="WARDEN_TEST_CALL_MAX_DURATION_SEC", ge=60, le=7200
    )
    warden_test_call_max_concurrent: int = Field(
        default=3, alias="WARDEN_TEST_CALL_MAX_CONCURRENT", ge=1, le=10
    )

    # Push Alerting (optional)
    warden_alert_webhook_url: str = Field(default="", alias="WARDEN_ALERT_WEBHOOK_URL")
    warden_alert_provider: Literal["auto", "lark", "telegram", "generic"] = Field(
        default="auto", alias="WARDEN_ALERT_PROVIDER"
    )
    warden_alert_telegram_chat_id: str = Field(
        default="", alias="WARDEN_ALERT_TELEGRAM_CHAT_ID"
    )
    warden_public_url: str = Field(
        default="https://muse-warden.example.com", alias="WARDEN_PUBLIC_URL"
    )

    # Event history retention
    warden_event_retention_per_account: int = Field(
        default=200, alias="WARDEN_EVENT_RETENTION_PER_ACCOUNT", ge=20, le=5000
    )
    warden_event_retention_days: int = Field(
        default=14, alias="WARDEN_EVENT_RETENTION_DAYS", ge=1, le=365
    )

    @field_validator("warden_master_key")
    @classmethod
    def _validate_master_key(cls, value: str) -> str:
        key = value.strip()
        if not key:
            raise ValueError(
                "WARDEN_MASTER_KEY is required and must not be empty. "
                "Generate one with `python -m muse_warden keygen`."
            )
        try:
            Fernet(key.encode("utf-8"))
        except Exception as exc:
            raise ValueError(
                "WARDEN_MASTER_KEY is invalid (expected URL-safe base64 32-byte Fernet key)."
            ) from exc
        return key

    @field_validator("cf_access_team_domain")
    @classmethod
    def _normalize_team_domain(cls, value: str) -> str:
        cleaned = value.strip().lower()
        for prefix in ("https://", "http://"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
        return cleaned.rstrip("/")

    @model_validator(mode="after")
    def _validate_auth_mode(self) -> "Settings":
        if self.warden_auth_mode == "cf_access":
            missing = []
            if not self.cf_access_team_domain:
                missing.append("CF_ACCESS_TEAM_DOMAIN")
            if not self.cf_access_aud.strip():
                missing.append("CF_ACCESS_AUD")
            if not self.allowed_emails:
                missing.append("CF_ACCESS_ALLOWED_EMAILS")
            if missing:
                raise ValueError(
                    "WARDEN_AUTH_MODE=cf_access requires: " + ", ".join(missing)
                )
        elif self.warden_auth_mode == "basic":
            if not self.warden_basic_user.strip():
                raise ValueError("WARDEN_AUTH_MODE=basic requires WARDEN_BASIC_USER")
            if not self.warden_basic_password_hash.strip().startswith("scrypt$"):
                raise ValueError(
                    "WARDEN_AUTH_MODE=basic requires WARDEN_BASIC_PASSWORD_HASH "
                    "generated via `python -m muse_warden hash-password`."
                )
        return self

    @model_validator(mode="after")
    def _validate_test_call_settings(self) -> "Settings":
        if self.warden_test_call_heartbeat_interval_sec >= self.warden_test_call_heartbeat_ttl_sec:
            raise ValueError(
                "WARDEN_TEST_CALL_HEARTBEAT_INTERVAL_SEC must be strictly less than "
                "WARDEN_TEST_CALL_HEARTBEAT_TTL_SEC."
            )
        return self

    @property
    def allowed_emails(self) -> set[str]:
        return {
            item.strip().lower()
            for item in self.cf_access_allowed_emails.split(",")
            if item.strip()
        }
