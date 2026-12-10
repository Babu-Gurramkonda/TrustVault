"""Application settings, read from environment variables (or a .env file).

Why this file matters: secrets and passwords must never be written in code.
If a required setting is missing or unsafe, the app refuses to start.
"""
import os
from functools import lru_cache
from pathlib import PurePosixPath, PureWindowsPath
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"

    # --- Database (application role ONLY; the owner password never appears here) ---
    app_database_url: SecretStr

    # --- Secrets (three different keys on purpose, see README) ---
    audit_hmac_key: SecretStr          # signs every audit-chain entry
    audit_pii_key: SecretStr           # hides unknown emails in failed-login audit entries
    audit_checkpoint_key: SecretStr    # signs checkpoints stored outside the database

    # --- Storage backend ('local' for dev/test, 'r2' for production) ---
    storage_backend: Literal["local", "r2"] = "local"
    originals_dir: str = "/var/lib/trustvault/originals"
    previews_dir: str = "/var/lib/trustvault/previews"
    audit_checkpoint_path: str = "/var/lib/trustvault/checkpoints/audit_checkpoints.jsonl"

    # --- Cloudflare R2 private object storage (required when storage_backend='r2') ---
    r2_endpoint_url: str | None = None
    r2_bucket_name: str | None = None
    r2_access_key_id: SecretStr | None = None
    r2_secret_access_key: SecretStr | None = None
    r2_region: str = "auto"

    # --- Frontend static serving & local dev CORS ---
    frontend_dist_dir: str | None = None
    cors_allowed_origins: list[str] = []
    app_base_url: str | None = None
    trusted_proxy_ips: list[str] = []

    # --- Auth rate limits ---
    auth_rate_limit_window_seconds: int = Field(default=300, ge=10, le=86400)
    login_rate_limit_per_ip: int = Field(default=20, ge=1, le=10000)
    register_rate_limit_per_ip: int = Field(default=10, ge=1, le=10000)
    forgot_password_rate_limit_per_ip: int = Field(default=10, ge=1, le=10000)
    forgot_password_cooldown_seconds: int = Field(default=60, ge=0, le=3600)
    reset_password_rate_limit_per_ip: int = Field(default=10, ge=1, le=10000)

    # --- Email delivery & password reset ---
    email_provider: Literal["smtp", "brevo"] = "smtp"
    brevo_api_key: SecretStr | None = None
    brevo_sender_name: str = "TrustVault"
    brevo_sender_email: str = "babugurramkonda78@gmail.com"
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from_email: str | None = None
    smtp_use_tls: bool = True
    smtp_use_ssl: bool = False
    password_reset_ttl_minutes: int = Field(default=30, ge=5, le=24 * 60)

    # --- Sessions ---
    session_idle_timeout_minutes: int = Field(default=15, ge=1, le=24 * 60)
    session_absolute_timeout_hours: int = Field(default=12, ge=1, le=24 * 30)
    cookie_secure: bool = True

    # --- Upload and preview limits ---
    max_upload_bytes: int = Field(default=25 * 1024 * 1024, ge=1, le=200 * 1024 * 1024)
    preview_max_pages: int = Field(default=50, ge=1, le=500)
    preview_max_pixels: int = Field(default=25_000_000, ge=10_000, le=100_000_000)

    # --- Renderer sandbox limits ---
    render_timeout_seconds: int = Field(default=30, ge=1, le=300)
    render_cpu_seconds: int = Field(default=20, ge=1, le=300)
    render_memory_limit_mb: int = Field(default=512, ge=64, le=8192)

    @field_validator("app_database_url")
    @classmethod
    def _database_url_must_use_psycopg(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith("postgresql+psycopg://"):
            raise ValueError("APP_DATABASE_URL must start with 'postgresql+psycopg://'")
        return value

    @field_validator("audit_hmac_key", "audit_pii_key", "audit_checkpoint_key")
    @classmethod
    def _secret_must_be_strong(cls, value: SecretStr) -> SecretStr:
        text = value.get_secret_value()
        if len(text) < MIN_SECRET_LENGTH:
            raise ValueError(f"must be at least {MIN_SECRET_LENGTH} characters long")
        if text.upper().startswith("CHANGE_ME"):
            raise ValueError("still has the placeholder value from .env.example")
        return value

    @field_validator("originals_dir", "previews_dir", "audit_checkpoint_path")
    @classmethod
    def _paths_must_be_absolute(cls, value: str) -> str:
        posix_path = PurePosixPath(value)
        win_path = PureWindowsPath(value)
        if ".." in posix_path.parts or ".." in win_path.parts:
            raise ValueError("must not contain '..' traversal segments")

        is_posix_abs = posix_path.is_absolute()
        is_win_abs = os.name == "nt" and win_path.is_absolute()
        if not (is_posix_abs or is_win_abs):
            raise ValueError("must be an absolute path")
        return value

    @field_validator("email_provider", mode="before")
    @classmethod
    def _normalize_email_provider(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("app_base_url")
    @classmethod
    def _validate_app_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        if not cleaned:
            return None
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("APP_BASE_URL must start with 'http://' or 'https://'")
        return cleaned

    @model_validator(mode="after")
    def _check_whole_configuration(self) -> "Settings":
        keys = {
            self.audit_hmac_key.get_secret_value(),
            self.audit_pii_key.get_secret_value(),
            self.audit_checkpoint_key.get_secret_value(),
        }
        if len(keys) != 3:
            raise ValueError("AUDIT_HMAC_KEY, AUDIT_PII_KEY and AUDIT_CHECKPOINT_KEY must all be different")
        if self.environment == "production" and not self.cookie_secure:
            raise ValueError("COOKIE_SECURE must be true in production")
        if self.originals_dir == self.previews_dir:
            raise ValueError("ORIGINALS_DIR and PREVIEWS_DIR must be different folders")
        if self.email_provider == "brevo":
            if not self.brevo_api_key or not self.brevo_api_key.get_secret_value().strip():
                raise ValueError("BREVO_API_KEY is required when EMAIL_PROVIDER='brevo'")
            if not self.brevo_sender_email.strip() or not self.brevo_sender_name.strip():
                raise ValueError("BREVO_SENDER_NAME and BREVO_SENDER_EMAIL must not be empty")
            if self.environment == "production" and not self.app_base_url:
                raise ValueError("APP_BASE_URL is required in production when EMAIL_PROVIDER='brevo'")
        if self.smtp_use_tls and self.smtp_use_ssl:
            raise ValueError("SMTP_USE_TLS and SMTP_USE_SSL cannot both be true")
        if self.email_provider == "smtp" and self.smtp_host and self.smtp_host.strip():
            has_sender = bool(
                (self.smtp_from_email and self.smtp_from_email.strip())
                or (self.smtp_username and self.smtp_username.strip())
            )
            if not has_sender:
                raise ValueError("SMTP_HOST requires SMTP_FROM_EMAIL (or SMTP_USERNAME)")
            if self.environment == "production" and not self.app_base_url:
                raise ValueError("APP_BASE_URL is required in production when SMTP_HOST is configured")
        if bool(self.smtp_username and self.smtp_username.strip()) != bool(
            self.smtp_password and self.smtp_password.get_secret_value().strip()
        ):
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be provided together")
        if self.storage_backend == "r2":
            missing = [
                name
                for name, val in (
                    ("R2_ENDPOINT_URL", self.r2_endpoint_url),
                    ("R2_BUCKET_NAME", self.r2_bucket_name),
                    ("R2_ACCESS_KEY_ID", self.r2_access_key_id),
                    ("R2_SECRET_ACCESS_KEY", self.r2_secret_access_key),
                )
                if not val or (isinstance(val, SecretStr) and not val.get_secret_value().strip())
            ]
            if missing:
                raise ValueError(f"STORAGE_BACKEND='r2' requires: {', '.join(missing)}")
        return self


@lru_cache
def get_settings() -> Settings:
    """Load settings once and reuse them."""
    return Settings()
