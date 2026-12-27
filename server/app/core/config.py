"""Server configuration loaded from environment variables and optional .env file."""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
