"""Database engine and session helpers with SQLite WAL mode and pragma setup."""

from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings


def _is_file_backed_sqlite(database_url: str) -> bool:
    """Return True if database_url points to a SQLite file on disk (not :memory:)."""
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return False
    db_path = url.database
    return bool(db_path and db_path != ":memory:")


def ensure_sqlite_parent_dir(database_url: str) -> None:
    """Create the parent directory for a file-backed SQLite database if missing."""
    if not _is_file_backed_sqlite(database_url):
        return
    db_path = make_url(database_url).database
    if db_path:
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)


def configure_sqlite_pragmas(engine: Engine) -> None:
    """Attach a connect listener that enforces SQLite foreign keys and WAL mode."""
    if engine.dialect.name != "sqlite":
        return

    file_backed = _is_file_backed_sqlite(str(engine.url))

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            # SQLite disables foreign key enforcement on every new connection by default.
            cursor.execute("PRAGMA foreign_keys=ON")
            # Wait up to 5 seconds on write contention instead of failing immediately.
            cursor.execute("PRAGMA busy_timeout=5000")
            if file_backed:
                # WAL lets readers and one writer run concurrently without blocking each other.
                cursor.execute("PRAGMA journal_mode=WAL")
                # Standard durable/fast pairing for WAL mode.
                cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine for the given or default database URL."""
    url = database_url or get_settings().resolved_database_url
    ensure_sqlite_parent_dir(url)

    connect_args: dict[str, Any] = {}
    if make_url(url).get_backend_name() == "sqlite":
        # Allows FastAPI sync endpoints to use connections across worker threads.
        connect_args["check_same_thread"] = False

    engine = create_engine(url, connect_args=connect_args)
    configure_sqlite_pragmas(engine)
    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a session factory bound to the given engine."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
