"""Core SQLAlchemy ORM models for Milestone 2 Step 1."""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UTCDateTime, utc_now


class DeviceStatus(StrEnum):
    """Lifecycle states for an enrolled device.

    Rejected devices are moved to DISABLED with approved_at left NULL.
    """

    PENDING = "pending"
    APPROVED = "approved"
    DISABLED = "disabled"


class Device(Base):
    """A managed device enrolled (or awaiting approval) on the server."""

    __tablename__ = "devices"
    __table_args__ = (
        # Prevents invalid status strings at the database level while staying portable to Postgres.
        CheckConstraint(
            "status IN ('pending', 'approved', 'disabled')",
            name="valid_status",
        ),
        # Speeds up dashboard filtering by status (for example, listing pending devices).
        Index("ix_devices_status", "status"),
    )

    # UUID avoids exposing sequential device counts in API URLs.
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    os: Mapped[str] = mapped_column(String(64), nullable=False)
    os_version: Mapped[str] = mapped_column(String(128), nullable=False)
    arch: Mapped[str] = mapped_column(String(64), nullable=False)
    agent_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    mac_address: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=DeviceStatus.PENDING.value,
    )
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    enrolled_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    disabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    credentials: Mapped[list["AgentCredential"]] = relationship(
        back_populates="device",
        passive_deletes=True,
    )
    metrics: Mapped[list["Metric"]] = relationship(
        back_populates="device",
        passive_deletes=True,
    )


class AgentCredential(Base):
    """Hashed per-device bearer token used by an agent to authenticate."""

    __tablename__ = "agent_credentials"
    __table_args__ = (
        # Speeds up looking up credential history for a device.
        Index("ix_agent_credentials_device_id", "device_id"),
        # Guarantees each device has at most one active (non-revoked) credential at a time.
        # Revoked rows remain for audit history while allowing token rotation.
        Index(
            "uq_agent_credentials_active_device",
            "device_id",
            unique=True,
            sqlite_where=text("revoked_at IS NULL"),
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # CASCADE deletes credentials if their owning device row is removed so no orphan tokens remain.
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    # UNIQUE prevents two devices or rows from sharing the same hashed token.
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    device: Mapped[Device] = relationship(back_populates="credentials")


class EnrollmentCode(Base):
    """Single-use, expiring code exchanged by a new agent to create a pending device."""

    __tablename__ = "enrollment_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # UNIQUE guarantees no two enrollment records store the same code hash.
    code_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # SET NULL keeps the record of the consumed code even if the enrolled device is later deleted.
    used_by_device_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("devices.id", ondelete="SET NULL"),
        nullable=True,
    )


class Metric(Base):
    """Health snapshot recorded for a device using the server's receive timestamp."""

    __tablename__ = "metrics"
    __table_args__ = (
        # Supports time-range chart queries and retention cleanup per device.
        Index("ix_metrics_device_id_timestamp", "device_id", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # CASCADE removes metrics when a device is deleted so no orphan telemetry remains.
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    # Always set from the server's clock on receipt, never trusted from the agent.
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    # BigInteger prevents 32-bit overflow (>2 GB) when migrating to Postgres later.
    disk_free_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disk_total_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    battery_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    device: Mapped[Device] = relationship(back_populates="metrics")


class User(Base):
    """Single admin account for the dashboard."""

    __tablename__ = "users"
    __table_args__ = (
        # Enforces the v1 single-admin design directly in the database.
        CheckConstraint("id = 1", name="single_admin"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # UNIQUE prevents duplicate usernames (defense in depth alongside single_admin).
    username: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    sessions: Mapped[list["AdminSession"]] = relationship(
        back_populates="user",
        passive_deletes=True,
    )


class AdminSession(Base):
    """Revocable server-side session for the admin dashboard."""

    __tablename__ = "admin_sessions"
    __table_args__ = (
        Index("ix_admin_sessions_user_id", "user_id"),
        Index("ix_admin_sessions_expires_at", "expires_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    # SHA-256 hash of the opaque cookie token so a leaked DB file cannot hijack live sessions.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # Intentionally stored raw (unlike session/agent tokens) because it is only useful when paired
    # with a valid session cookie, and GET /api/auth/me returns it so the dashboard can resume.
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")


class AuditLog(Base):
    """Append-only record of security-sensitive actions.

    Intentionally has no foreign keys so audit entries survive device deletions.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        # Speeds up reverse-chronological log views and retention queries.
        Index("ix_audit_log_timestamp", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False, default=utc_now)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
