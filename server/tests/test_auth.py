"""Security-first tests for admin authentication, sessions, CSRF, rate limiting, and CLI."""

import logging
import sys
import threading
import time
import types
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from argon2 import PasswordHasher
from fastapi import Depends
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import Engine, select
from starlette.requests import Request

from app.api.deps import get_client_ip, require_admin, require_csrf
from app.cli import main as cli_main
from app.core import security
from app.core.config import Settings
from app.db import AdminSession, AuditLog, User, create_db_engine, create_session_factory
from app.main import create_app
from app.services import auth_service

SERVER_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = SERVER_ROOT / "alembic.ini"
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "correct-horse-battery-staple"


class FakeWallClock:
    """Mutable UTC clock for deterministic session expiry tests."""

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now += timedelta(**kwargs)


class FakeMonotonicClock:
    """Mutable monotonic clock for deterministic sliding-window rate-limit tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def db_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Configure an isolated migrated SQLite database for each test."""
    db_file = tmp_path / "muster.db"
    url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("MUSTER_DATABASE_URL", url)
    command.upgrade(Config(str(ALEMBIC_INI)), "head")
    return url


@pytest.fixture
def engine(db_url: str) -> Generator[Engine, None, None]:
    """Yield a SQLAlchemy engine bound to the isolated test DB and dispose it cleanly."""
    eng = create_db_engine(db_url)
    try:
        yield eng
    finally:
        eng.dispose()


@pytest.fixture
def wall_clock() -> FakeWallClock:
    return FakeWallClock()


@pytest.fixture
def mono_clock() -> FakeMonotonicClock:
    return FakeMonotonicClock()


def _make_settings(db_url: str, **overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "database_url": db_url,
        "host": "127.0.0.1",
        "cookie_secure": True,
        "session_ttl_hours": 12,
        "login_rate_limit_max_attempts": 5,
        "login_rate_limit_window_seconds": 300,
        "login_global_rate_limit_max_attempts": 20,
        "login_global_rate_limit_window_seconds": 900,
        "enable_api_docs": False,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _seed_admin(
    engine: Engine,
    username: str = ADMIN_USERNAME,
    password: str = ADMIN_PASSWORD,
    now: datetime | None = None,
) -> None:
    session_factory = create_session_factory(engine)
    with session_factory() as db:
        auth_service.create_admin_account(
            db,
            username=username,
            password=password,
            now=now or datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC),
        )


def _iter_effective_routes(app: Any) -> list[Any]:
    """Yield effective route objects across both flat APIRoute and FastAPI _IncludedRouter."""
    collected: list[Any] = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            collected.append(route)
        elif hasattr(route, "effective_route_contexts"):
            collected.extend(route.effective_route_contexts())
    return collected


def _has_dependency(route: Any, target: Any) -> bool:
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        if dep.call is target:
            return True
        stack.extend(dep.dependencies)
    return False


def _login(
    client: TestClient,
    username: str = ADMIN_USERNAME,
    password: str = ADMIN_PASSWORD,
    headers: dict[str, str] | None = None,
) -> Any:
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers=headers,
    )


def test_cookie_secure_refused_on_non_loopback_host() -> None:
    """Refuse to start with cookie_secure=False unless bound to a loopback address."""
    for loopback in ("127.0.0.1", "::1", "[::1]", "localhost", "LOCALHOST", "127.0.1.1"):
        settings = Settings(_env_file=None, host=loopback, cookie_secure=False)
        assert settings.cookie_secure is False

    for non_loopback in ("0.0.0.0", "::", "192.168.1.50", "100.64.0.1", "muster.local"):
        with pytest.raises(ValidationError, match="loopback"):
            Settings(_env_file=None, host=non_loopback, cookie_secure=False)


def test_api_docs_disabled_by_default(
    db_url: str,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """/docs, /redoc, and /openapi.json return 404 by default."""
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            resp = client.get(path)
            assert resp.status_code == 404, path


def test_api_docs_can_be_enabled_for_dev(
    db_url: str,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Setting enable_api_docs=True exposes FastAPI docs routes."""
    app = create_app(
        _make_settings(db_url, cookie_secure=False, enable_api_docs=True),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        assert client.get("/openapi.json").status_code == 200
        assert client.get("/docs").status_code == 200
        assert client.get("/redoc").status_code == 200


def test_default_deny_route_audit(
    db_url: str,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Only GET /health and POST /api/auth/login lack the require_admin dependency."""
    app = create_app(
        _make_settings(db_url),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    public_routes: set[tuple[str, str]] = set()
    protected_routes: set[tuple[str, str]] = set()
    for route in _iter_effective_routes(app):
        has_admin = _has_dependency(route, require_admin)
        has_csrf = _has_dependency(route, require_csrf)
        for method in route.methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            if has_admin:
                assert has_csrf, f"{method} {route.path} has require_admin without require_csrf"
                protected_routes.add((method, route.path))
            else:
                public_routes.add((method, route.path))

    assert public_routes == {("GET", "/health"), ("POST", "/api/auth/login")}
    assert protected_routes == {("GET", "/api/auth/me"), ("POST", "/api/auth/logout")}


def test_security_and_cache_control_headers(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Global security headers are present, and auth responses set Cache-Control: no-store."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.headers["x-content-type-options"] == "nosniff"
        assert health.headers["referrer-policy"] == "no-referrer"
        assert health.headers["x-frame-options"] == "DENY"

        bad_login = _login(client, password="wrong-password")
        assert bad_login.status_code == 401
        assert bad_login.headers["cache-control"] == "no-store"
        assert bad_login.headers["x-content-type-options"] == "nosniff"

        ok_login = _login(client)
        assert ok_login.status_code == 200
        assert ok_login.headers["cache-control"] == "no-store"

        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.headers["cache-control"] == "no-store"

        logout = client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": ok_login.json()["csrf_token"]},
        )
        assert logout.status_code == 204
        assert logout.headers["cache-control"] == "no-store"

        # Non-auth /api/* paths (including 404 responses) also set Cache-Control: no-store.
        missing_api = client.get("/api/does-not-exist")
        assert missing_api.status_code == 404
        assert missing_api.headers["cache-control"] == "no-store"

        # Validation error responses under /api/* also carry no-store.
        bad_payload = client.post("/api/auth/login", json={"username": "admin"})
        assert bad_payload.status_code == 422
        assert bad_payload.headers["cache-control"] == "no-store"


def test_unauthenticated_requests_rejected(
    db_url: str,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Protected routes return 401 with no cookie or a garbage cookie."""
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        assert client.get("/api/auth/me").status_code == 401
        assert client.post("/api/auth/logout").status_code == 401

        client.cookies.set("muster_session", "not-a-real-session-token")
        assert client.get("/api/auth/me").status_code == 401
        assert client.post("/api/auth/logout").status_code == 401


def test_login_cookie_flags_and_hashed_token_storage(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Session cookie has HttpOnly, SameSite=Strict, Path=/, Secure; raw token never hits DB."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=True),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app, base_url="https://testserver") as client:
        resp = _login(client)
        assert resp.status_code == 200
        body = resp.json()
        assert body["username"] == ADMIN_USERNAME
        assert isinstance(body["csrf_token"], str) and len(body["csrf_token"]) >= 32
        assert "password" not in resp.text.lower()
        assert "token_hash" not in body

        set_cookie = resp.headers["set-cookie"]
        set_cookie_lower = set_cookie.lower()
        assert "httponly" in set_cookie_lower
        assert "samesite=strict" in set_cookie_lower
        assert "path=/" in set_cookie_lower
        assert "secure" in set_cookie_lower

        raw_session_token = client.cookies.get("muster_session")
        assert raw_session_token is not None
        assert raw_session_token not in resp.text

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        rows = db.scalars(select(AdminSession)).all()
        assert len(rows) == 1
        assert rows[0].token_hash != raw_session_token
        assert rows[0].token_hash == security.hash_token(raw_session_token)
        # CSRF token is intentionally stored raw so /api/auth/me can return it.
        assert rows[0].csrf_token == body["csrf_token"]

    # When cookie_secure=False on loopback, the Secure attribute is omitted.
    dev_app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(dev_app) as client:
        dev_resp = _login(client)
        assert dev_resp.status_code == 200
        dev_cookie = dev_resp.headers["set-cookie"].lower()
        assert "httponly" in dev_cookie
        assert "samesite=strict" in dev_cookie
        assert "secure" not in dev_cookie


def test_logged_out_cookie_rejected(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Reusing a session cookie after logout returns 401 and sets revoked_at."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        login_resp = _login(client)
        assert login_resp.status_code == 200
        old_cookie = client.cookies.get("muster_session")
        csrf_token = login_resp.json()["csrf_token"]
        assert old_cookie is not None

        logout_resp = client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert logout_resp.status_code == 204

        # Replay the captured pre-logout cookie.
        client.cookies.set("muster_session", old_cookie)
        assert client.get("/api/auth/me").status_code == 401
        assert client.post(
            "/api/auth/logout", headers={"X-CSRF-Token": csrf_token}
        ).status_code == (401)


def test_csrf_protection_and_cross_session_rejection(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """State-changing routes reject missing, bogus, or another session's CSRF token."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client_a, TestClient(app) as client_b:
        login_a = _login(client_a)
        login_b = _login(client_b)
        assert login_a.status_code == 200
        assert login_b.status_code == 200

        csrf_a = login_a.json()["csrf_token"]
        csrf_b = login_b.json()["csrf_token"]
        assert csrf_a != csrf_b

        # /api/auth/me returns the same session-bound CSRF token.
        me_a = client_a.get("/api/auth/me")
        assert me_a.status_code == 200
        assert me_a.json()["csrf_token"] == csrf_a

        # Missing CSRF token -> 403.
        assert client_a.post("/api/auth/logout").status_code == 403
        # Wrong CSRF token -> 403.
        assert client_a.post("/api/auth/logout", headers={"X-CSRF-Token": "wrong"}).status_code == (
            403
        )
        # Session B's CSRF token used with Session A's cookie -> 403.
        assert client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_b}).status_code == (
            403
        )
        # Session A is still alive after rejected CSRF attempts.
        assert client_a.get("/api/auth/me").status_code == 200

        # Matching CSRF token succeeds.
        assert client_a.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_a}).status_code == (
            204
        )
        # Session B remains unaffected.
        assert client_b.get("/api/auth/me").status_code == 200


def test_csrf_enforced_for_unusual_method_and_none_token(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Any method except GET, HEAD, OPTIONS requires CSRF; verify_csrf_token rejects None."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )

    @app.api_route(
        "/api/test-unusual",
        methods=["PROPFIND"],
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def unusual_endpoint() -> dict[str, bool]:
        return {"ok": True}

    with TestClient(app) as client:
        login_resp = _login(client)
        assert login_resp.status_code == 200
        csrf = login_resp.json()["csrf_token"]

        assert client.request("PROPFIND", "/api/test-unusual").status_code == 403
        assert (
            client.request(
                "PROPFIND",
                "/api/test-unusual",
                headers={"X-CSRF-Token": "wrong"},
            ).status_code
            == 403
        )
        ok = client.request(
            "PROPFIND",
            "/api/test-unusual",
            headers={"X-CSRF-Token": csrf},
        )
        assert ok.status_code == 200
        assert ok.json() == {"ok": True}

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        session_row = db.scalars(select(AdminSession)).first()
        assert session_row is not None
        assert auth_service.verify_csrf_token(session_row, None) is False
        assert auth_service.verify_csrf_token(session_row, "") is False
        assert auth_service.verify_csrf_token(session_row, csrf) is True


def test_validate_session_touches_last_seen_only_after_60_seconds(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """validate_session only updates last_seen_at when strictly more than 60 seconds old."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    session_factory = create_session_factory(engine)
    start_time = wall_clock()

    with TestClient(app) as client:
        assert _login(client).status_code == 200

        wall_clock.advance(seconds=59)
        assert client.get("/api/auth/me").status_code == 200
        with session_factory() as db:
            row = db.scalars(select(AdminSession)).one()
            assert row.last_seen_at == start_time

        wall_clock.advance(seconds=1)  # Exactly 60 seconds old.
        assert client.get("/api/auth/me").status_code == 200
        with session_factory() as db:
            row = db.scalars(select(AdminSession)).one()
            assert row.last_seen_at == start_time

        wall_clock.advance(seconds=1)  # 61 seconds old: now updates.
        expected_seen = wall_clock()
        assert client.get("/api/auth/me").status_code == 200
        with session_factory() as db:
            row = db.scalars(select(AdminSession)).one()
            assert row.last_seen_at == expected_seen


def test_session_expiry_boundary_and_cleanup_on_login(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Session works 1s before expiry, fails at exact expiry, and expired rows are deleted."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False, session_ttl_hours=12),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        login_resp = _login(client)
        assert login_resp.status_code == 200
        expired_cookie = client.cookies.get("muster_session")
        assert expired_cookie is not None

        # 1 second before the 12-hour boundary: still valid.
        wall_clock.advance(hours=12, seconds=-1)
        assert client.get("/api/auth/me").status_code == 200

        # Exact 12-hour boundary: rejected.
        wall_clock.advance(seconds=1)
        assert client.get("/api/auth/me").status_code == 401

        # Successful login triggers delete_expired_sessions().
        fresh_login = _login(client)
        assert fresh_login.status_code == 200
        fresh_cookie = client.cookies.get("muster_session")
        assert fresh_cookie is not None and fresh_cookie != expired_cookie

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        rows = db.scalars(select(AdminSession)).all()
        assert len(rows) == 1
        assert rows[0].token_hash == security.hash_token(fresh_cookie)


def test_anti_enumeration_and_dummy_verify(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No-admin, unknown-user, and wrong-password return identical 401 and equalize timing."""
    calls: list[str] = []
    real_dummy = security.verify_dummy_password

    def spy_dummy(password: str) -> None:
        calls.append(password)
        real_dummy(password)

    monkeypatch.setattr(auth_service, "verify_dummy_password", spy_dummy)

    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        no_admin = _login(client, username="admin", password="wrong-password")
        assert no_admin.status_code == 401
        assert no_admin.json() == {"detail": "Invalid credentials"}
        assert len(calls) == 1

        _seed_admin(engine, now=wall_clock())

        unknown_user = _login(client, username="nobody", password="wrong-password")
        assert unknown_user.status_code == 401
        assert unknown_user.json() == {"detail": "Invalid credentials"}
        assert len(calls) == 2

        wrong_pw = _login(client, username=ADMIN_USERNAME, password="wrong-password")
        assert wrong_pw.status_code == 401
        assert wrong_pw.json() == {"detail": "Invalid credentials"}
        assert len(calls) == 2


def test_password_length_bound_and_strict_login_schema(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Login rejects passwords over 128 chars and unexpected extra fields."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        long_secret = "x" * 129
        too_long = _login(client, password=long_secret)
        assert too_long.status_code == 422
        assert long_secret not in too_long.text
        for err in too_long.json()["detail"]:
            assert "input" not in err

        extra_secret = "secret-extra-field-value"
        extra_field = client.post(
            "/api/auth/login",
            json={
                "username": ADMIN_USERNAME,
                "password": ADMIN_PASSWORD,
                "remember_me": extra_secret,
            },
        )
        assert extra_field.status_code == 422
        assert ADMIN_PASSWORD not in extra_field.text
        assert extra_secret not in extra_field.text
        for err in extra_field.json()["detail"]:
            assert "input" not in err


def test_per_ip_rate_limit_ignores_xff_and_checks_before_hashing(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Per-IP limit blocks after 5 failures, ignores X-Forwarded-For, skips hashing, audits once."""
    _seed_admin(engine, now=wall_clock())
    hash_calls = 0
    real_verify = security.verify_password

    def spy_verify(password_hash: str, password: str) -> bool:
        nonlocal hash_calls
        hash_calls += 1
        return real_verify(password_hash, password)

    monkeypatch.setattr(auth_service, "verify_password", spy_verify)

    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app, client=("192.0.2.10", 50000)) as client:
        for i in range(5):
            resp = _login(
                client,
                password="bad-password",
                # Rotating spoofed X-Forwarded-For must not bypass the per-IP limit.
                headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
            )
            assert resp.status_code == 401
        assert hash_calls == 5

        # 6th and 7th attempts are blocked before Argon2 runs.
        blocked_1 = _login(client, password=ADMIN_PASSWORD)
        blocked_2 = _login(client, password=ADMIN_PASSWORD)
        assert blocked_1.status_code == 429
        assert blocked_2.status_code == 429
        assert int(blocked_1.headers["retry-after"]) > 0
        assert hash_calls == 5

        # Only ONE auth.login.rate_limited audit row is written for this blocked window.
        session_factory = create_session_factory(engine)
        with session_factory() as db:
            rate_rows = db.scalars(
                select(AuditLog).where(AuditLog.action == "auth.login.rate_limited")
            ).all()
            assert len(rate_rows) == 1
            assert rate_rows[0].details is not None
            assert rate_rows[0].details["scope"] == "ip"

        # After the 5-minute window expires, login succeeds again and clears the IP bucket.
        mono_clock.advance(301)
        ok_resp = _login(client)
        assert ok_resp.status_code == 200
        assert hash_calls == 6


def test_global_rate_limit_across_multiple_ips(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Global cap blocks after 20 failures across IPs in 15 min and logs only once per window."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    # 20 distinct IPs each make 1 failed attempt (never hitting the per-IP limit of 5).
    for i in range(20):
        with TestClient(app, client=(f"192.0.2.{i + 1}", 40000 + i)) as client:
            resp = _login(client, password="wrong-password")
            assert resp.status_code == 401

    # Brand new IPs hit the global cap.
    with TestClient(app, client=("198.51.100.1", 50001)) as client_x:
        blocked_1 = _login(client_x, password=ADMIN_PASSWORD)
        assert blocked_1.status_code == 429
        assert int(blocked_1.headers["retry-after"]) > 0

    with TestClient(app, client=("198.51.100.2", 50002)) as client_y:
        blocked_2 = _login(client_y, password=ADMIN_PASSWORD)
        assert blocked_2.status_code == 429

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        rate_rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login.rate_limited")
        ).all()
        assert len(rate_rows) == 1
        assert rate_rows[0].details is not None
        assert rate_rows[0].details["scope"] == "global"

    # Advancing 5 min is NOT enough (global window is 15 min).
    mono_clock.advance(301)
    with TestClient(app, client=("198.51.100.3", 50003)) as client_z:
        assert _login(client_z, password=ADMIN_PASSWORD).status_code == 429

    # Advancing past 15 min resets the global window.
    mono_clock.advance(600)
    with TestClient(app, client=("198.51.100.3", 50003)) as client_z:
        assert _login(client_z, password=ADMIN_PASSWORD).status_code == 200


def test_concurrent_bad_logins_respect_limit_atomically(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parallel bad logins reserve slots under the lock so only `limit` reach verify_password."""
    _seed_admin(engine, now=wall_clock())
    counter_lock = threading.Lock()
    verify_calls = 0
    real_verify = security.verify_password

    def slow_spy_verify(password_hash: str, password: str) -> bool:
        nonlocal verify_calls
        with counter_lock:
            verify_calls += 1
        # Delay so non-atomic check-then-record limiters let every thread slip past check().
        time.sleep(0.05)
        return real_verify(password_hash, password)

    monkeypatch.setattr(auth_service, "verify_password", slow_spy_verify)

    max_attempts = 5
    num_threads = 15
    app = create_app(
        _make_settings(db_url, cookie_secure=False, login_rate_limit_max_attempts=max_attempts),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    barrier = threading.Barrier(num_threads)

    with TestClient(app, client=("192.0.2.50", 50000)):
        # Keep one lifespan open so workers share app.state.engine without disposing it mid-test.
        def worker() -> int:
            worker_client = TestClient(app, client=("192.0.2.50", 50000))
            barrier.wait(timeout=10)
            return _login(worker_client, password="wrong-password").status_code

        with ThreadPoolExecutor(max_workers=num_threads) as pool:
            statuses = list(pool.map(lambda _: worker(), range(num_threads)))

    assert statuses.count(401) == max_attempts
    assert statuses.count(429) == num_threads - max_attempts
    assert verify_calls == max_attempts

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        rate_rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login.rate_limited")
        ).all()
        assert len(rate_rows) == 1


def test_rate_limiter_refunds_only_own_global_reservation_on_success(
    mono_clock: FakeMonotonicClock,
) -> None:
    """Successful logins refund their own global reservation without clearing other failures."""
    limiter = auth_service.LoginRateLimiter(
        max_attempts=5,
        window_seconds=300,
        global_max_attempts=3,
        global_window_seconds=900,
        clock=mono_clock,
    )

    # 2 real failures from distinct IPs leave 1 slot in the global window.
    assert limiter.check("192.0.2.1").allowed is True
    mono_clock.advance(1)
    assert limiter.check("192.0.2.2").allowed is True
    mono_clock.advance(1)

    # Repeated valid logins reserve then refund their own slot without exhausting the cap.
    for _ in range(5):
        decision = limiter.check("192.0.2.3")
        assert decision.allowed is True
        limiter.record_success("192.0.2.3", reserved_at=decision.reserved_at)
        mono_clock.advance(1)

    # The 2 earlier failures are still counted, so 1 more failure fills the global cap.
    assert limiter.check("192.0.2.4").allowed is True
    blocked = limiter.check("192.0.2.5")
    assert blocked.allowed is False
    assert blocked.scope == "global"


def test_failed_login_commits_audit_before_raising(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """_record_failed_login commits the audit entry before InvalidCredentialsError is raised."""
    _seed_admin(engine, now=wall_clock())
    session_factory = create_session_factory(engine)
    settings = _make_settings(db_url, cookie_secure=False)
    limiter = auth_service.LoginRateLimiter(clock=mono_clock)

    for username in ("missing-user", ADMIN_USERNAME):
        with session_factory() as db:
            with pytest.raises(auth_service.InvalidCredentialsError):
                auth_service.authenticate_admin(
                    db,
                    username=username,
                    password="wrong-password",
                    client_ip="192.0.2.77",
                    settings=settings,
                    rate_limiter=limiter,
                    now=wall_clock(),
                )
            # Check from a separate session before the request session closes.
            with session_factory() as reader_db:
                rows = reader_db.scalars(
                    select(AuditLog).where(AuditLog.action == "auth.login.failed")
                ).all()
            expected = 1 if username == "missing-user" else 2
            assert len(rows) == expected


def test_missing_client_maps_to_unknown_ip_key() -> None:
    """get_client_ip returns 'unknown' when request.client is None or has an empty host."""
    missing_scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/login",
        "headers": [],
        "client": None,
    }
    empty_host_scope: dict[str, Any] = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/login",
        "headers": [],
        "client": ("", 0),
    }
    assert get_client_ip(Request(missing_scope)) == "unknown"
    assert get_client_ip(Request(empty_host_scope)) == "unknown"


def test_audit_log_omits_username_on_failure_and_never_logs_secrets(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Failed login audit entries never store the submitted username or password."""
    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    mistyped_secret = "super-secret-mistyped-pw"
    with caplog.at_level(logging.DEBUG), TestClient(app) as client:
        fail_resp = _login(client, username=mistyped_secret, password="wrong-password")
        assert fail_resp.status_code == 401

        ok_resp = _login(client)
        assert ok_resp.status_code == 200
        raw_session = client.cookies.get("muster_session") or ""
        csrf = ok_resp.json()["csrf_token"]
        assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204

    assert ADMIN_PASSWORD not in caplog.text
    assert mistyped_secret not in caplog.text
    assert raw_session not in caplog.text

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()
        actions = [row.action for row in rows]
        assert actions == [
            "auth.admin.created",
            "auth.login.failed",
            "auth.login.succeeded",
            "auth.logout",
        ]
        failed = rows[1]
        assert failed.actor == "anonymous"
        assert failed.target is None
        assert mistyped_secret not in str(failed.details)
        assert "wrong-password" not in str(failed.details)

        for row in rows:
            serialized = f"{row.actor} {row.action} {row.target} {row.details}"
            assert ADMIN_PASSWORD not in serialized
            assert raw_session not in serialized


def test_argon2id_hashing_and_transparent_rehash(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
) -> None:
    """Passwords use Argon2id and upgrade transparently when parameters increase."""
    # Seed with weaker Argon2id parameters so needs_rehash() returns True.
    weak_hasher = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
    weak_hash = weak_hasher.hash(ADMIN_PASSWORD)
    assert weak_hash.startswith("$argon2id$")

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        db.add(
            User(id=1, username=ADMIN_USERNAME, password_hash=weak_hash, created_at=wall_clock())
        )
        db.commit()

    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        resp = _login(client)
        assert resp.status_code == 200

    with session_factory() as db:
        user = db.get(User, 1)
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != weak_hash
        assert security.verify_password(user.password_hash, ADMIN_PASSWORD)
        assert not security.needs_rehash(user.password_hash)


def test_cli_create_admin_interactive_and_refuses_overwrite(
    db_url: str,
    engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI prompts via getpass, rejects --password, creates id=1, and refuses overwrite."""
    # Passing --password must fail.
    with pytest.raises(SystemExit):
        cli_main(["create-admin", "--password", ADMIN_PASSWORD])

    # Mismatched passwords fail.
    answers = iter([ADMIN_PASSWORD, "different-password"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    assert cli_main(["create-admin"]) != 0

    # Short password (< 12 chars) fails.
    answers = iter(["short-pw", "short-pw"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    assert cli_main(["create-admin"]) != 0

    # Valid run creates id=1 and logs auth.admin.created.
    answers = iter([ADMIN_PASSWORD, ADMIN_PASSWORD])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    assert cli_main(["create-admin", "--username", "owner"]) == 0

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        user = db.get(User, 1)
        assert user is not None
        assert user.username == "owner"
        assert user.password_hash.startswith("$argon2id$")
        assert security.verify_password(user.password_hash, ADMIN_PASSWORD)

        audit = db.scalars(select(AuditLog).where(AuditLog.action == "auth.admin.created")).all()
        assert len(audit) == 1

    # Re-running refuses to overwrite existing admin.
    answers = iter(["another-valid-password", "another-valid-password"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    assert cli_main(["create-admin", "--username", "attacker"]) != 0

    with session_factory() as db:
        user = db.get(User, 1)
        assert user is not None
        assert user.username == "owner"


def test_cli_reset_admin_password_updates_hash_and_revokes_sessions(
    db_url: str,
    engine: Engine,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """reset-admin-password rejects --password, updates hash, revokes sessions, and audits."""
    # Passing --password must fail.
    with pytest.raises(SystemExit):
        cli_main(["reset-admin-password", "--password", ADMIN_PASSWORD])

    # Fails if admin account does not exist yet.
    answers = iter(["new-strong-password", "new-strong-password"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    assert cli_main(["reset-admin-password"]) != 0

    _seed_admin(engine, now=wall_clock())
    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    with TestClient(app) as client:
        assert _login(client, password=ADMIN_PASSWORD).status_code == 200
        old_cookie = client.cookies.get("muster_session")
        assert old_cookie is not None

        # Mismatched passwords fail.
        answers = iter(["new-strong-password", "different-password"])
        monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
        assert cli_main(["reset-admin-password"]) != 0

        # Valid reset updates password and revokes the existing session.
        new_password = "brand-new-strong-password"
        answers = iter([new_password, new_password])
        monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
        assert cli_main(["reset-admin-password"]) == 0

        client.cookies.set("muster_session", old_cookie)
        assert client.get("/api/auth/me").status_code == 401
        assert _login(client, password=ADMIN_PASSWORD).status_code == 401
        assert _login(client, password=new_password).status_code == 200

    session_factory = create_session_factory(engine)
    with session_factory() as db:
        user = db.get(User, 1)
        assert user is not None
        assert security.verify_password(user.password_hash, new_password)
        audit = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.admin.password_reset")
        ).all()
        assert len(audit) == 1
        assert audit[0].details == {"revoked_sessions": 1}


def test_cli_serve_invokes_uvicorn_and_warns_non_loopback(
    db_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """serve runs uvicorn with validated Settings and warns when binding beyond loopback."""
    recorded: dict[str, Any] = {}
    fake_uvicorn = types.ModuleType("uvicorn")

    def fake_run(app: Any, **kwargs: Any) -> None:
        recorded["app"] = app
        recorded["kwargs"] = kwargs

    fake_uvicorn.run = fake_run  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)
    monkeypatch.setenv("MUSTER_HOST", "0.0.0.0")
    monkeypatch.setenv("MUSTER_PORT", "8123")
    monkeypatch.setenv("MUSTER_COOKIE_SECURE", "true")
    monkeypatch.setenv("MUSTER_LOG_LEVEL", "WARNING")

    assert cli_main(["serve"]) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "0.0.0.0" in captured.err
    assert recorded["kwargs"] == {
        "host": "0.0.0.0",
        "port": 8123,
        "log_level": "warning",
        "proxy_headers": False,
    }


def test_cli_serve_reports_missing_uvicorn(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """serve exits non-zero with a clear error when uvicorn is not installed."""
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    assert cli_main(["serve"]) == 1
    captured = capsys.readouterr()
    assert "uvicorn" in captured.err.lower()


def test_unhandled_exception_returns_generic_json_500_with_security_headers(
    db_url: str,
    wall_clock: FakeWallClock,
    mono_clock: FakeMonotonicClock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unhandled exceptions return generic JSON 500 with security headers and no leaked data."""
    # Alembic's fileConfig() in the db_url fixture disables pre-imported loggers by default.
    monkeypatch.setattr(logging.getLogger("app.main"), "disabled", False)

    app = create_app(
        _make_settings(db_url, cookie_secure=False),
        clock=wall_clock,
        monotonic_clock=mono_clock,
    )
    secret_marker = "super-secret-internal-token-value"
    cookie_marker = "secret-cookie-value-123"
    password_marker = "secret-password-value-456"

    @app.post("/api/boom")
    def boom_api() -> dict[str, str]:
        raise RuntimeError(f"DB exploded with {secret_marker}")

    @app.get("/non-api-boom")
    def boom_non_api() -> dict[str, str]:
        raise RuntimeError("boom outside api")

    with (
        caplog.at_level(logging.ERROR, logger="app.main"),
        TestClient(app, raise_server_exceptions=False) as client,
    ):
        client.cookies.set("muster_session", cookie_marker)
        resp = client.post(
            "/api/boom",
            json={"password": password_marker, "token": secret_marker},
        )
        assert resp.status_code == 500
        assert resp.json() == {"detail": "Internal server error"}
        assert resp.headers["x-content-type-options"] == "nosniff"
        assert resp.headers["referrer-policy"] == "no-referrer"
        assert resp.headers["x-frame-options"] == "DENY"
        assert resp.headers["cache-control"] == "no-store"
        # Neither the exception details/traceback nor request secrets appear in the response.
        for leak in (secret_marker, cookie_marker, password_marker, "Traceback", "RuntimeError"):
            assert leak not in resp.text

        # Non-/api/* errors still get baseline security headers.
        non_api_resp = client.get("/non-api-boom")
        assert non_api_resp.status_code == 500
        assert non_api_resp.json() == {"detail": "Internal server error"}
        assert non_api_resp.headers["x-content-type-options"] == "nosniff"
        assert non_api_resp.headers["referrer-policy"] == "no-referrer"
        assert non_api_resp.headers["x-frame-options"] == "DENY"

    # Full traceback is logged server-side, without request body/cookie secrets.
    assert "RuntimeError" in caplog.text
    assert secret_marker in caplog.text
    assert password_marker not in caplog.text
    assert cookie_marker not in caplog.text


def test_cli_serve_refuses_unmigrated_or_stale_database(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """serve exits before starting uvicorn if the DB is not at the latest Alembic head."""
    called = False
    fake_uvicorn = types.ModuleType("uvicorn")

    def fake_run(*_args: Any, **_kwargs: Any) -> None:
        nonlocal called
        called = True

    fake_uvicorn.run = fake_run  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)

    # Case 1: completely empty (unmigrated) temp database.
    empty_db = tmp_path / "empty.db"
    monkeypatch.setenv("MUSTER_DATABASE_URL", f"sqlite:///{empty_db.as_posix()}")
    assert cli_main(["serve"]) == 1
    assert called is False
    empty_err = capsys.readouterr().err
    assert "uv run alembic upgrade head" in empty_err

    # Case 2: database migrated only to revision 0001 (missing 0002).
    stale_db = tmp_path / "stale.db"
    monkeypatch.setenv("MUSTER_DATABASE_URL", f"sqlite:///{stale_db.as_posix()}")
    command.upgrade(Config(str(ALEMBIC_INI)), "0001")
    assert cli_main(["serve"]) == 1
    assert called is False
    stale_err = capsys.readouterr().err
    assert "0001" in stale_err
    assert "uv run alembic upgrade head" in stale_err
