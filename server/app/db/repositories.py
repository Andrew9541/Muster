"""Database repository helpers for users, admin sessions, and audit logs.

Repositories contain only data-access queries and flush changes without committing,
so callers (services) control transaction boundaries.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.db.models import AdminSession, AuditLog, User


def get_user_by_id(db: Session, user_id: int) -> User | None:
    """Return the user with the given primary key, or None."""
    return db.get(User, user_id)


def get_user_by_username(db: Session, username: str) -> User | None:
    """Return the user matching username, or None."""
    stmt = select(User).where(User.username == username)
    return db.scalars(stmt).first()


def create_admin_user(
    db: Session,
    *,
    username: str,
    password_hash: str,
    created_at: datetime,
) -> User:
    """Insert the single admin account (explicit id=1)."""
    user = User(
        id=1,
        username=username,
        password_hash=password_hash,
        created_at=created_at,
    )
    db.add(user)
    db.flush()
    return user


def update_user_login_metadata(
    db: Session,
    user: User,
    *,
    last_login_at: datetime,
    new_password_hash: str | None = None,
) -> None:
    """Update last_login_at and optionally replace password_hash after an Argon2 rehash."""
    user.last_login_at = last_login_at
    if new_password_hash is not None:
        user.password_hash = new_password_hash
    db.flush()


def update_user_password(
    db: Session,
    user: User,
    *,
    password_hash: str,
) -> None:
    """Replace a user's stored password hash."""
    user.password_hash = password_hash
    db.flush()


def create_admin_session(
    db: Session,
    *,
    user_id: int,
    token_hash: str,
    csrf_token: str,
    created_at: datetime,
    expires_at: datetime,
) -> AdminSession:
    """Insert a new server-side admin session row."""
    admin_session = AdminSession(
        user_id=user_id,
        token_hash=token_hash,
        csrf_token=csrf_token,
        created_at=created_at,
        last_seen_at=created_at,
        expires_at=expires_at,
    )
    db.add(admin_session)
    db.flush()
    return admin_session


def get_admin_session_by_token_hash(db: Session, token_hash: str) -> AdminSession | None:
    """Look up an admin session by its SHA-256 cookie token hash."""
    stmt = select(AdminSession).where(AdminSession.token_hash == token_hash)
    return db.scalars(stmt).first()


def touch_admin_session(db: Session, admin_session: AdminSession, *, seen_at: datetime) -> None:
    """Update last_seen_at on an active session."""
    admin_session.last_seen_at = seen_at
    db.flush()


def revoke_admin_session(db: Session, admin_session: AdminSession, *, revoked_at: datetime) -> None:
    """Mark an admin session as revoked."""
    admin_session.revoked_at = revoked_at
    db.flush()


def revoke_all_user_sessions(
    db: Session,
    *,
    user_id: int,
    revoked_at: datetime,
) -> int:
    """Revoke all active sessions belonging to user_id and return how many were revoked."""
    stmt = (
        update(AdminSession)
        .where(AdminSession.user_id == user_id, AdminSession.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )
    result = db.execute(stmt)
    return int(result.rowcount or 0)


def delete_expired_sessions(db: Session, *, now: datetime) -> int:
    """Delete admin sessions whose expiry timestamp has passed."""
    stmt = delete(AdminSession).where(AdminSession.expires_at <= now)
    result = db.execute(stmt)
    return int(result.rowcount or 0)


def create_audit_log_entry(
    db: Session,
    *,
    timestamp: datetime,
    actor: str,
    action: str,
    target: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a row to the audit_log table."""
    entry = AuditLog(
        timestamp=timestamp,
        actor=actor,
        action=action,
        target=target,
        details=details,
    )
    db.add(entry)
    db.flush()
    return entry
