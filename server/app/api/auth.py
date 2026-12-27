"""Admin authentication endpoints (login, session info, and logout)."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.api.deps import (
    get_client_ip,
    get_clock,
    get_db_session,
    get_rate_limiter,
    get_settings_dep,
    require_admin,
)
from app.core.config import Settings
from app.core.security import MAX_PASSWORD_LENGTH
from app.services import auth_service
from app.services.auth_service import (
    AuthenticatedAdmin,
    InvalidCredentialsError,
    LoginRateLimiter,
    RateLimitExceededError,
)

public_router = APIRouter(prefix="/api/auth", tags=["auth"])
protected_router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    """Strict request schema for admin login."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class AuthSessionResponse(BaseModel):
    """Session details returned to the dashboard after login or session verification."""

    username: str
    csrf_token: str
    expires_at: datetime


# Plain def handlers ensure Argon2id runs in FastAPI's worker thread pool, not the event loop.
@public_router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    rate_limiter: Annotated[LoginRateLimiter, Depends(get_rate_limiter)],
    clock: Annotated[Callable[[], datetime], Depends(get_clock)],
) -> AuthSessionResponse:
    """Authenticate the admin user and set an HttpOnly, SameSite=Strict session cookie."""
    try:
        result = auth_service.authenticate_admin(
            db,
            username=payload.username,
            password=payload.password,
            client_ip=get_client_ip(request),
            settings=settings,
            rate_limiter=rate_limiter,
            now=clock(),
        )
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts",
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from None
    except InvalidCredentialsError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        ) from None

    response.set_cookie(
        key=settings.cookie_name,
        value=result.session_token,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )
    return AuthSessionResponse(
        username=result.username,
        csrf_token=result.csrf_token,
        expires_at=result.expires_at,
    )


@protected_router.get("/me", response_model=AuthSessionResponse)
def get_me(
    admin: Annotated[AuthenticatedAdmin, Depends(require_admin)],
) -> AuthSessionResponse:
    """Return the active admin session metadata and its bound CSRF token."""
    return AuthSessionResponse(
        username=admin.user.username,
        csrf_token=admin.session.csrf_token,
        expires_at=admin.session.expires_at,
    )


@protected_router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    db: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings_dep)],
    clock: Annotated[Callable[[], datetime], Depends(get_clock)],
    admin: Annotated[AuthenticatedAdmin, Depends(require_admin)],
) -> Response:
    """Revoke the active admin session and clear the session cookie."""
    auth_service.logout_session(
        db,
        admin=admin,
        client_ip=get_client_ip(request),
        now=clock(),
    )
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(
        key=settings.cookie_name,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )
    return response
