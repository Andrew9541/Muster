"""FastAPI dependencies for configuration, DB sessions, authentication, and CSRF checks."""

from collections.abc import Callable, Generator
from datetime import datetime
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.services import auth_service
from app.services.auth_service import AuthenticatedAdmin, LoginRateLimiter

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
CSRF_HEADER_NAME = "X-CSRF-Token"


def get_settings_dep(request: Request) -> Settings:
    """Return the Settings object stored on app.state."""
    return request.app.state.settings


def get_rate_limiter(request: Request) -> LoginRateLimiter:
    """Return the LoginRateLimiter instance stored on app.state."""
    return request.app.state.rate_limiter


def get_clock(request: Request) -> Callable[[], datetime]:
    """Return the UTC wall clock function stored on app.state."""
    return request.app.state.clock


def get_client_ip(request: Request) -> str:
    """Return the direct peer IP address without trusting spoofable forwarding headers."""
    if request.client is None or not request.client.host:
        return "unknown"
    return request.client.host


def get_db_session(request: Request) -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session for the request, rolling back on unhandled exceptions."""
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def require_admin(
    request: Request,
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    clock: Annotated[Callable[[], datetime], Depends(get_clock)],
) -> AuthenticatedAdmin:
    """Authenticate a dashboard request using the server-side session cookie."""
    raw_token = request.cookies.get(settings.cookie_name)
    authenticated = auth_service.validate_session(db, raw_token=raw_token, now=clock())
    if authenticated is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return authenticated


def require_csrf(
    request: Request,
    admin: Annotated[AuthenticatedAdmin, Depends(require_admin)],
) -> None:
    """Enforce synchronizer CSRF tokens on all state-changing dashboard requests."""
    if request.method not in STATE_CHANGING_METHODS:
        return
    provided = request.headers.get(CSRF_HEADER_NAME)
    if not auth_service.verify_csrf_token(admin.session, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )
