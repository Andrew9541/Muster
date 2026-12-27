"""Tests for server config, Alembic migrations, SQLite WAL mode, and core DB constraints."""

import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, inspect, select, text
from sqlalchemy.exc import IntegrityError, StatementError

from app.core.config import Settings
from app.db import (
    AdminSession,
    AgentCredential,
    AuditLog,
    Device,
    DeviceStatus,
    EnrollmentCode,
    Metric,
    User,
    create_db_engine,
    create_session_factory,
    utc_now,
)

SERVER_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = SERVER_ROOT / "alembic.ini"
EXPECTED_TABLES = {
    "devices",
    "agent_credentials",
    "enrollment_codes",
    "metrics",
    "users",
    "admin_sessions",
    "audit_log",
}


def _make_alembic_config() -> Config:
    return Config(str(ALEMBIC_INI))


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Point MUSTER_DATABASE_URL at an isolated SQLite file inside tmp_path."""
    db_file = tmp_path / "nested" / "muster.db"
    url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("MUSTER_DATABASE_URL", url)
    return url


@pytest.fixture
def migrated_engine(db_url: str) -> Generator[Engine, None, None]:
    """Run Alembic upgrade head against db_url, yield an engine, and dispose it cleanly."""
    command.upgrade(_make_alembic_config(), "head")
    engine = create_db_engine()
    try:
        yield engine
    finally:
        # Windows keeps SQLite file locks until pooled connections are closed.
        engine.dispose()


def _make_device(**overrides: object) -> Device:
    defaults: dict[str, object] = {
        "name": "laptop-1",
        "os": "windows",
        "os_version": "11 24H2",
        "arch": "x86_64",
        "agent_version": "0.1.0",
        "last_ip": "100.64.0.10",
        "capabilities": {"tags": ["dev"]},
        "status": DeviceStatus.PENDING.value,
    }
    defaults.update(overrides)
    return Device(**defaults)


def test_settings_default_database_url_uses_data_dir(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without MUSTER_DATABASE_URL, settings point at <data_dir>/muster.db."""
    monkeypatch.delenv("MUSTER_DATABASE_URL", raising=False)
    monkeypatch.delenv("MUSTER_DATA_DIR", raising=False)
    settings = Settings(_env_file=None)
    assert settings.resolved_database_url == "sqlite:///data/muster.db"

    monkeypatch.setenv("MUSTER_DATA_DIR", "custom_data")
    custom = Settings(_env_file=None)
    assert custom.resolved_database_url == "sqlite:///custom_data/muster.db"


def test_migration_upgrade_downgrade_round_trip(db_url: str) -> None:
    """Alembic creates the six expected tables, downgrades cleanly, and re-upgrades."""
    cfg = _make_alembic_config()
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names()) - {"alembic_version"}
        assert tables == EXPECTED_TABLES

        device_indexes = {idx["name"] for idx in inspector.get_indexes("devices")}
        assert "ix_devices_status" in device_indexes

        cred_indexes = {idx["name"] for idx in inspector.get_indexes("agent_credentials")}
        assert "ix_agent_credentials_device_id" in cred_indexes
        assert "uq_agent_credentials_active_device" in cred_indexes

        metric_indexes = {idx["name"] for idx in inspector.get_indexes("metrics")}
        assert "ix_metrics_device_id_timestamp" in metric_indexes

        audit_indexes = {idx["name"] for idx in inspector.get_indexes("audit_log")}
        assert "ix_audit_log_timestamp" in audit_indexes
        assert inspector.get_foreign_keys("audit_log") == []

        metric_cols = {col["name"] for col in inspector.get_columns("metrics")}
        assert {"disk_free_bytes", "disk_total_bytes", "uptime_seconds"} <= metric_cols

        device_cols = {col["name"] for col in inspector.get_columns("devices")}
        assert {"agent_version", "last_ip"} <= device_cols

        code_cols = {col["name"] for col in inspector.get_columns("enrollment_codes")}
        assert "used_by_device_id" in code_cols

        session_indexes = {idx["name"] for idx in inspector.get_indexes("admin_sessions")}
        assert {"ix_admin_sessions_user_id", "ix_admin_sessions_expires_at"} <= session_indexes

        session_cols = {col["name"] for col in inspector.get_columns("admin_sessions")}
        assert {
            "id",
            "user_id",
            "token_hash",
            "csrf_token",
            "created_at",
            "last_seen_at",
            "expires_at",
            "revoked_at",
        } <= session_cols
    finally:
        engine.dispose()

    command.downgrade(cfg, "base")

    engine = create_db_engine(db_url)
    try:
        remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
        assert remaining == set()
    finally:
        engine.dispose()

    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    try:
        assert set(inspect(engine).get_table_names()) - {"alembic_version"} == EXPECTED_TABLES
    finally:
        engine.dispose()


def test_sqlite_wal_and_foreign_keys_enabled(migrated_engine: Engine) -> None:
    """File-backed SQLite connections enable WAL journal mode and foreign key checks."""
    with migrated_engine.connect() as conn:
        journal_mode = conn.execute(text("PRAGMA journal_mode")).scalar_one()
        foreign_keys = conn.execute(text("PRAGMA foreign_keys")).scalar_one()
        busy_timeout = conn.execute(text("PRAGMA busy_timeout")).scalar_one()

    assert journal_mode.lower() == "wal"
    assert foreign_keys == 1
    assert busy_timeout == 5000


def test_utc_datetime_rejects_naive_and_normalizes_aware(migrated_engine: Engine) -> None:
    """UTCDateTime rejects naive datetimes on write and returns UTC-aware datetimes on read."""
    session_factory = create_session_factory(migrated_engine)

    # Naive datetime must be rejected.
    with session_factory() as session:
        session.add(_make_device(enrolled_at=datetime(2026, 12, 26, 12, 0, 0)))
        with pytest.raises(StatementError, match="Naive datetimes are not allowed"):
            session.commit()
        session.rollback()

    # Non-UTC aware datetime must round-trip normalized to UTC.
    est = timezone(timedelta(hours=-5))
    local_time = datetime(2026, 12, 26, 12, 0, 0, tzinfo=est)
    with session_factory() as session:
        device = _make_device(enrolled_at=local_time, last_seen=None)
        session.add(device)
        session.commit()
        device_id = device.id

    with session_factory() as session:
        stored = session.get(Device, device_id)
        assert stored is not None
        assert isinstance(stored.id, uuid.UUID)
        assert stored.enrolled_at.tzinfo == UTC
        assert stored.enrolled_at == datetime(2026, 12, 26, 17, 0, 0, tzinfo=UTC)
        assert stored.last_seen is None


def test_device_status_check_constraint(migrated_engine: Engine) -> None:
    """Only pending, approved, and disabled are valid device statuses."""
    session_factory = create_session_factory(migrated_engine)

    with session_factory() as session:
        session.add(_make_device(status="rejected"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    with session_factory() as session:
        for status in (DeviceStatus.PENDING, DeviceStatus.APPROVED, DeviceStatus.DISABLED):
            session.add(_make_device(name=f"dev-{status.value}", status=status.value))
        session.commit()


def test_agent_credential_partial_unique_and_constraints(migrated_engine: Engine) -> None:
    """A device can have at most one non-revoked credential, while keeping revoked history."""
    session_factory = create_session_factory(migrated_engine)

    with session_factory() as session:
        device = _make_device()
        session.add(device)
        session.commit()
        device_id = device.id

    # Orphan device_id fails foreign key check.
    with session_factory() as session:
        session.add(AgentCredential(device_id=uuid.uuid4(), token_hash="orphan-hash"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # First active credential succeeds.
    with session_factory() as session:
        cred1 = AgentCredential(device_id=device_id, token_hash="hash-1")
        session.add(cred1)
        session.commit()
        cred1_id = cred1.id

    # Second active credential for the same device violates partial unique index.
    with session_factory() as session:
        session.add(AgentCredential(device_id=device_id, token_hash="hash-2"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # Duplicate token_hash fails even if revoked.
    with session_factory() as session:
        session.add(
            AgentCredential(
                device_id=device_id,
                token_hash="hash-1",
                revoked_at=utc_now(),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # After revoking the first credential, a new active credential is allowed.
    with session_factory() as session:
        cred1 = session.get(AgentCredential, cred1_id)
        assert cred1 is not None
        cred1.revoked_at = utc_now()
        session.commit()

    with session_factory() as session:
        session.add(AgentCredential(device_id=device_id, token_hash="hash-2"))
        session.commit()

    # Multiple revoked rows for the same device are allowed.
    with session_factory() as session:
        session.add(
            AgentCredential(
                device_id=device_id,
                token_hash="hash-3",
                revoked_at=utc_now(),
            )
        )
        session.commit()


def test_single_admin_user_constraint(migrated_engine: Engine) -> None:
    """The users table enforces id = 1 at the database level."""
    session_factory = create_session_factory(migrated_engine)

    with session_factory() as session:
        session.add(User(id=1, username="admin", password_hash="argon2-placeholder"))
        session.commit()

    with session_factory() as session:
        session.add(User(id=2, username="other", password_hash="argon2-placeholder"))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_enrollment_code_constraints_and_device_deletion_behavior(
    migrated_engine: Engine,
) -> None:
    """Deleting a device cascades credentials/metrics, nulls enrollment FK, keeps audit_log."""
    session_factory = create_session_factory(migrated_engine)

    with session_factory() as session:
        device = _make_device()
        session.add(device)
        session.flush()
        device_id = device.id

        session.add(AgentCredential(device_id=device_id, token_hash="tok-hash"))
        session.add(
            Metric(
                device_id=device_id,
                cpu_percent=12.5,
                memory_percent=40.0,
                disk_free_bytes=50_000_000_000,
                disk_total_bytes=256_000_000_000,
                battery_percent=88.0,
                uptime_seconds=3600,
            )
        )
        session.add(
            EnrollmentCode(
                code_hash="code-hash-1",
                expires_at=utc_now() + timedelta(minutes=10),
                used_at=utc_now(),
                used_by_device_id=device_id,
            )
        )
        session.add(
            AuditLog(
                actor="admin",
                action="device.enroll",
                target=str(device_id),
                details={"name": device.name},
            )
        )
        session.commit()

    # Duplicate code_hash is rejected.
    with session_factory() as session:
        session.add(
            EnrollmentCode(
                code_hash="code-hash-1",
                expires_at=utc_now() + timedelta(minutes=10),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # Orphan metric device_id is rejected.
    with session_factory() as session:
        session.add(Metric(device_id=uuid.uuid4(), cpu_percent=1.0))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # Deleting the device triggers CASCADE / SET NULL while leaving audit_log intact.
    with session_factory() as session:
        device = session.get(Device, device_id)
        assert device is not None
        session.delete(device)
        session.commit()

    with session_factory() as session:
        assert session.scalars(select(AgentCredential)).all() == []
        assert session.scalars(select(Metric)).all() == []

        codes = session.scalars(select(EnrollmentCode)).all()
        assert len(codes) == 1
        assert codes[0].used_by_device_id is None

        logs = session.scalars(select(AuditLog)).all()
        assert len(logs) == 1
        assert logs[0].target == str(device_id)


def test_admin_session_constraints_and_user_cascade(migrated_engine: Engine) -> None:
    """admin_sessions enforces unique token_hash, UTC timestamps, and FK cascade on user delete."""
    session_factory = create_session_factory(migrated_engine)

    with session_factory() as session:
        session.add(User(id=1, username="admin", password_hash="argon2-placeholder"))
        session.commit()

    # Orphan user_id fails foreign key check.
    with session_factory() as session:
        session.add(
            AdminSession(
                user_id=99,
                token_hash="a" * 64,
                csrf_token="csrf-1",
                expires_at=utc_now() + timedelta(hours=12),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # Naive expires_at is rejected by UTCDateTime.
    with session_factory() as session:
        session.add(
            AdminSession(
                user_id=1,
                token_hash="b" * 64,
                csrf_token="csrf-2",
                expires_at=datetime(2026, 12, 27, 12, 0, 0),
            )
        )
        with pytest.raises(StatementError, match="Naive datetimes are not allowed"):
            session.commit()
        session.rollback()

    # Valid session persists raw csrf_token and UTC-aware timestamps.
    expires = utc_now() + timedelta(hours=12)
    with session_factory() as session:
        admin_session = AdminSession(
            user_id=1,
            token_hash="c" * 64,
            csrf_token="raw-csrf-token",
            expires_at=expires,
        )
        session.add(admin_session)
        session.commit()

    # Duplicate token_hash is rejected.
    with session_factory() as session:
        session.add(
            AdminSession(
                user_id=1,
                token_hash="c" * 64,
                csrf_token="other-csrf-token",
                expires_at=expires,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

    # Deleting the admin user cascades to admin_sessions.
    with session_factory() as session:
        user = session.get(User, 1)
        assert user is not None
        session.delete(user)
        session.commit()

    with session_factory() as session:
        assert session.scalars(select(AdminSession)).all() == []
