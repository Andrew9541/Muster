"""Server configuration loaded from environment variables and optional .env file."""

import ipaddress
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def is_loopback_host(host: str) -> bool:
    """Return True if host refers to a loopback address (localhost, 127.0.0.0/8, ::1)."""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


class Settings(BaseSettings):
    """Application settings prefixed with MUSTER_."""

    model_config = SettingsConfigDict(
        env_prefix="MUSTER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Bind to loopback by default so the server is never exposed accidentally.
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Persistent data directory; the default SQLite DB lives at <data_dir>/muster.db.
    data_dir: Path = Path("./data")
    # Optional explicit SQLAlchemy URL override (for example, in tests or Postgres later).
    database_url: str | None = None

    # Interactive API docs (/docs, /redoc, /openapi.json) stay disabled unless opted in for dev.
    enable_api_docs: bool = False

    # Admin session cookie and lifetime settings.
    cookie_name: str = Field(default="muster_session", min_length=1, max_length=64)
    cookie_secure: bool = True
    session_ttl_hours: int = Field(default=12, ge=1, le=168)

    # Login failure rate limiting (per-IP and global sliding windows).
    login_rate_limit_max_attempts: int = Field(default=5, ge=1, le=50)
    login_rate_limit_window_seconds: int = Field(default=300, ge=10, le=3600)
    login_global_rate_limit_max_attempts: int = Field(default=20, ge=1, le=500)
    login_global_rate_limit_window_seconds: int = Field(default=900, ge=10, le=7200)

    @model_validator(mode="after")
    def _validate_cookie_security(self) -> "Settings":
        """Refuse insecure session cookies unless bound strictly to a loopback address."""
        if not self.cookie_secure and not is_loopback_host(self.host):
            raise ValueError(
                "MUSTER_COOKIE_SECURE=false is only allowed when MUSTER_HOST is a loopback address."
            )
        return self

    @property
    def resolved_database_url(self) -> str:
        """Return the configured database URL, or default to <data_dir>/muster.db."""
        if self.database_url:
            return self.database_url
        db_path = (self.data_dir / "muster.db").as_posix()
        return f"sqlite:///{db_path}"


def get_settings() -> Settings:
    """Load and return the current server settings."""
    return Settings()
