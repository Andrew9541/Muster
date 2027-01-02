"""Authentication, server-side session, CSRF, and login rate-limiting business logic."""

import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    constant_time_equals,
    generate_opaque_token,
    hash_password,
    hash_token,
    needs_rehash,
    verify_dummy_password,
    verify_password,
)
from app.db import AdminSession, User, repositories, utc_now

SESSION_TOUCH_INTERVAL = timedelta(seconds=60)


class AuthError(Exception):
    """Base error for authentication and admin-setup operations."""


class InvalidCredentialsError(AuthError):
    """Raised on any failed login attempt without revealing which field was wrong."""


class RateLimitExceededError(AuthError):
    """Raised when per-IP or global login failure limits are exceeded."""

    def __init__(self, *, retry_after_seconds: int, scope: str) -> None:
        super().__init__(f"Login rate limit exceeded ({scope}).")
        self.retry_after_seconds = retry_after_seconds
        self.scope = scope


class AdminAlreadyExistsError(AuthError):
    """Raised when create-admin is invoked after the single admin account already exists."""


class AdminNotFoundError(AuthError):
    """Raised when an operation requires an admin account that has not been created yet."""


class InvalidPasswordError(AuthError):
    """Raised when a new admin password violates length constraints."""


@dataclass(frozen=True)
class RateLimitDecision:
    """Outcome of checking (and atomically reserving) a login rate-limit slot."""

    allowed: bool
    retry_after_seconds: int = 0
    scope: str | None = None
    should_audit: bool = False
    reserved_at: float | None = None


@dataclass(frozen=True)
class LoginResult:
    """Successful login data returned to the API layer once."""

    username: str
    session_token: str
    csrf_token: str
    expires_at: datetime


@dataclass(frozen=True)
class AuthenticatedAdmin:
    """Verified admin user and active session loaded for a protected request."""

    user: User
    session: AdminSession


class LoginRateLimiter:
    """Thread-safe, in-memory sliding-window limiter for per-IP and global login failures.

    Designed for a single-process v1 server; state resets on process restart.
    """

    def __init__(
        self,
        *,
        max_attempts: int = 5,
        window_seconds: int = 300,
        global_max_attempts: int = 20,
        global_window_seconds: int = 900,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._global_max_attempts = global_max_attempts
        self._global_window_seconds = global_window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._ip_failures: dict[str, deque[float]] = {}
        self._ip_audit_emitted: set[str] = set()
        self._global_failures: deque[float] = deque()
        self._global_audit_emitted = False

    def _prune_deque(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _prune_global(self, now: float) -> None:
        self._prune_deque(self._global_failures, now - self._global_window_seconds)
        if len(self._global_failures) < self._global_max_attempts:
            self._global_audit_emitted = False

    def _prune_ip(self, client_ip: str, now: float) -> deque[float] | None:
        bucket = self._ip_failures.get(client_ip)
        if bucket is None:
            self._ip_audit_emitted.discard(client_ip)
            return None
        self._prune_deque(bucket, now - self._window_seconds)
        if len(bucket) < self._max_attempts:
            self._ip_audit_emitted.discard(client_ip)
        if not bucket:
            del self._ip_failures[client_ip]
            return None
        return bucket

    def _prune_stale_ips(self, now: float) -> None:
        if len(self._ip_failures) < 256:
            return
        for ip in list(self._ip_failures):
            self._prune_ip(ip, now)

    def _retry_after(self, oldest_timestamp: float, window_seconds: int, now: float) -> int:
        remaining = (oldest_timestamp + window_seconds) - now
        return max(1, math.ceil(remaining))

    def _refund_global(self, reserved_at: float | None) -> None:
        if reserved_at is None:
            return
        # Search from the newest end so concurrent failures from other IPs stay intact.
        for index in range(len(self._global_failures) - 1, -1, -1):
            if self._global_failures[index] == reserved_at:
                del self._global_failures[index]
                break
        if len(self._global_failures) < self._global_max_attempts:
            self._global_audit_emitted = False

    def check(self, client_ip: str) -> RateLimitDecision:
        """Atomically check rate limits and reserve a slot while holding the lock.

        Reserving before password hashing prevents concurrent requests from all passing
        the check simultaneously. Call record_success() with decision.reserved_at to
        refund a slot after valid credentials are verified.
        """
        with self._lock:
            now = self._clock()
            self._prune_global(now)
            if len(self._global_failures) >= self._global_max_attempts:
                should_audit = not self._global_audit_emitted
                self._global_audit_emitted = True
                retry_after = self._retry_after(
                    self._global_failures[0],
                    self._global_window_seconds,
                    now,
                )
                return RateLimitDecision(
                    allowed=False,
                    retry_after_seconds=retry_after,
                    scope="global",
                    should_audit=should_audit,
                )

            ip_bucket = self._prune_ip(client_ip, now)
            if ip_bucket is not None and len(ip_bucket) >= self._max_attempts:
                should_audit = client_ip not in self._ip_audit_emitted
                self._ip_audit_emitted.add(client_ip)
                retry_after = self._retry_after(ip_bucket[0], self._window_seconds, now)
                return RateLimitDecision(
                    allowed=False,
                    retry_after_seconds=retry_after,
                    scope="ip",
                    should_audit=should_audit,
                )

            self._prune_stale_ips(now)
            self._global_failures.append(now)
            if ip_bucket is None:
                ip_bucket = deque()
                self._ip_failures[client_ip] = ip_bucket
            ip_bucket.append(now)

            return RateLimitDecision(allowed=True, reserved_at=now)

    def record_success(self, client_ip: str, *, reserved_at: float | None = None) -> None:
        """Refund this login's global reservation and clear the per-IP failure bucket."""
        with self._lock:
            self._refund_global(reserved_at)
            self._ip_failures.pop(client_ip, None)
            self._ip_audit_emitted.discard(client_ip)


def create_admin_account(
    db: Session,
    *,
    username: str,
    password: str,
    now: datetime | None = None,
) -> User:
    """Create the single admin account (id=1) or fail if it already exists."""
    cleaned_username = username.strip()
    if not cleaned_username or len(cleaned_username) > 128:
        raise ValueError("Username must be between 1 and 128 characters.")
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters."
        )
    if repositories.get_user_by_id(db, 1) is not None:
        raise AdminAlreadyExistsError("Admin account already exists; refusing to overwrite.")

    current_time = now or utc_now()
    password_hash = hash_password(password)
    try:
        user = repositories.create_admin_user(
            db,
            username=cleaned_username,
            password_hash=password_hash,
            created_at=current_time,
        )
        repositories.create_audit_log_entry(
            db,
            timestamp=current_time,
            actor="cli",
            action="auth.admin.created",
            target=str(user.id),
            details={"username": user.username},
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise AdminAlreadyExistsError(
            "Admin account already exists; refusing to overwrite."
        ) from exc
    return user


def reset_admin_password(
    db: Session,
    *,
    password: str,
    now: datetime | None = None,
) -> User:
    """Replace the single admin password hash, revoke all active sessions, and audit."""
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        raise InvalidPasswordError(
            f"Password must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters."
        )
    user = repositories.get_user_by_id(db, 1)
    if user is None:
        raise AdminNotFoundError("Admin account does not exist; run create-admin first.")

    current_time = now or utc_now()
    password_hash = hash_password(password)
    repositories.update_user_password(db, user, password_hash=password_hash)
    revoked_count = repositories.revoke_all_user_sessions(
        db,
        user_id=user.id,
        revoked_at=current_time,
    )
    repositories.create_audit_log_entry(
        db,
        timestamp=current_time,
        actor="cli",
        action="auth.admin.password_reset",
        target=str(user.id),
        details={"revoked_sessions": revoked_count},
    )
    db.commit()
    return user


def _record_failed_login(
    db: Session,
    *,
    client_ip: str,
    timestamp: datetime,
) -> None:
    """Audit a failed attempt and commit before raising, without storing submitted credentials."""
    repositories.create_audit_log_entry(
        db,
        timestamp=timestamp,
        actor="anonymous",
        action="auth.login.failed",
        target=None,
        details={"ip": client_ip, "reason": "invalid_credentials"},
    )
    db.commit()


def authenticate_admin(
    db: Session,
    *,
    username: str,
    password: str,
    client_ip: str,
    settings: Settings,
    rate_limiter: LoginRateLimiter,
    now: datetime | None = None,
) -> LoginResult:
    """Validate credentials, apply rate limits, create a server-side session, and audit."""
    current_time = now or utc_now()

    # Always check the rate limiter before DB lookups or Argon2id hashing.
    decision = rate_limiter.check(client_ip)
    if not decision.allowed:
        if decision.should_audit:
            repositories.create_audit_log_entry(
                db,
                timestamp=current_time,
                actor="anonymous",
                action="auth.login.rate_limited",
                target=None,
                details={
                    "ip": client_ip,
                    "scope": decision.scope,
                    "reason": "rate_limited",
                },
            )
            db.commit()
        raise RateLimitExceededError(
            retry_after_seconds=decision.retry_after_seconds,
            scope=decision.scope or "ip",
        )

    user = repositories.get_user_by_username(db, username)
    if user is None or not constant_time_equals(user.username, username):
        verify_dummy_password(password)
        _record_failed_login(
            db,
            client_ip=client_ip,
            timestamp=current_time,
        )
        raise InvalidCredentialsError("Invalid credentials")

    if not verify_password(user.password_hash, password):
        _record_failed_login(
            db,
            client_ip=client_ip,
            timestamp=current_time,
        )
        raise InvalidCredentialsError("Invalid credentials")

    rate_limiter.record_success(client_ip, reserved_at=decision.reserved_at)
    new_password_hash = hash_password(password) if needs_rehash(user.password_hash) else None
    repositories.delete_expired_sessions(db, now=current_time)

    session_token = generate_opaque_token()
    csrf_token = generate_opaque_token()
    expires_at = current_time + timedelta(hours=settings.session_ttl_hours)

    repositories.create_admin_session(
        db,
        user_id=user.id,
        token_hash=hash_token(session_token),
        csrf_token=csrf_token,
        created_at=current_time,
        expires_at=expires_at,
    )
    repositories.update_user_login_metadata(
        db,
        user,
        last_login_at=current_time,
        new_password_hash=new_password_hash,
    )
    repositories.create_audit_log_entry(
        db,
        timestamp=current_time,
        actor=user.username,
        action="auth.login.succeeded",
        target=str(user.id),
        details={"ip": client_ip},
    )
    db.commit()

    return LoginResult(
        username=user.username,
        session_token=session_token,
        csrf_token=csrf_token,
        expires_at=expires_at,
    )


def validate_session(
    db: Session,
    *,
    raw_token: str | None,
    now: datetime | None = None,
) -> AuthenticatedAdmin | None:
    """Validate an opaque session cookie token against active server-side sessions."""
    if not raw_token:
        return None
    current_time = now or utc_now()
    admin_session = repositories.get_admin_session_by_token_hash(db, hash_token(raw_token))
    if admin_session is None:
        return None
    if admin_session.revoked_at is not None:
        return None
    if admin_session.expires_at <= current_time:
        return None

    user = repositories.get_user_by_id(db, admin_session.user_id)
    if user is None:
        return None

    if (current_time - admin_session.last_seen_at) > SESSION_TOUCH_INTERVAL:
        repositories.touch_admin_session(db, admin_session, seen_at=current_time)
        db.commit()
    return AuthenticatedAdmin(user=user, session=admin_session)


def verify_csrf_token(admin_session: AdminSession, provided_token: str | None) -> bool:
    """Verify the X-CSRF-Token header against the session's stored token in constant time."""
    if provided_token is None or not provided_token:
        return False
    return constant_time_equals(admin_session.csrf_token, provided_token)


def logout_session(
    db: Session,
    *,
    admin: AuthenticatedAdmin,
    client_ip: str,
    now: datetime | None = None,
) -> None:
    """Revoke the current admin session and record the logout event."""
    current_time = now or utc_now()
    repositories.revoke_admin_session(db, admin.session, revoked_at=current_time)
    repositories.create_audit_log_entry(
        db,
        timestamp=current_time,
        actor=admin.user.username,
        action="auth.logout",
        target=str(admin.user.id),
        details={"ip": client_ip},
    )
    db.commit()
