"""FastAPI application factory with default-deny routing and security headers.

Run with:
    uv run uvicorn --factory app.main:create_app --host 127.0.0.1 --port 8000
"""

import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime

from fastapi import APIRouter, Depends, FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api import auth, health
from app.api.deps import require_admin, require_csrf
from app.core.config import Settings, get_settings
from app.db import create_db_engine, create_session_factory, utc_now
from app.services.auth_service import LoginRateLimiter

logger = logging.getLogger(__name__)


def _apply_security_headers(request: Request, response: Response) -> Response:
    """Attach baseline security headers and no-store caching for /api/* routes."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    path = request.url.path
    if path == "/api" or path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def create_app(
    settings: Settings | None = None,
    *,
    clock: Callable[[], datetime] | None = None,
    monotonic_clock: Callable[[], float] | None = None,
) -> FastAPI:
    """Create and configure the Muster FastAPI app without import-time side effects."""
    resolved_settings = settings or get_settings()
    wall_clock = clock or utc_now
    mono_clock = monotonic_clock or time.monotonic

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = create_db_engine(resolved_settings.resolved_database_url)
        app.state.engine = engine
        app.state.session_factory = create_session_factory(engine)
        try:
            yield
        finally:
            engine.dispose()

    docs_url = "/docs" if resolved_settings.enable_api_docs else None
    redoc_url = "/redoc" if resolved_settings.enable_api_docs else None
    openapi_url = "/openapi.json" if resolved_settings.enable_api_docs else None

    app = FastAPI(
        title="Muster Server",
        version="0.1.0",
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.clock = wall_clock
    app.state.rate_limiter = LoginRateLimiter(
        max_attempts=resolved_settings.login_rate_limit_max_attempts,
        window_seconds=resolved_settings.login_rate_limit_window_seconds,
        global_max_attempts=resolved_settings.login_global_rate_limit_max_attempts,
        global_window_seconds=resolved_settings.login_global_rate_limit_window_seconds,
        clock=mono_clock,
    )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """Return 422 validation errors without echoing submitted input values (e.g. passwords)."""
        sanitized_errors = []
        for error in exc.errors():
            cleaned = {key: value for key, value in error.items() if key != "input"}
            if "ctx" in cleaned and isinstance(cleaned["ctx"], dict):
                cleaned["ctx"] = {key: str(value) for key, value in cleaned["ctx"].items()}
            sanitized_errors.append(cleaned)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": sanitized_errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        """Log full traceback server-side and return a generic JSON 500 with security headers."""
        logger.exception(
            "Unhandled exception during %s %s",
            request.method,
            request.url.path,
            exc_info=exc,
        )
        response = JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )
        # ServerErrorMiddleware runs outside BaseHTTPMiddleware, so apply headers here too.
        return _apply_security_headers(request, response)

    @app.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        return _apply_security_headers(request, response)

    # Public routes (explicitly allowed without authentication).
    app.include_router(health.router)
    app.include_router(auth.public_router)

    # Default-deny protected routes: require a valid admin session and CSRF token.
    protected_api = APIRouter(dependencies=[Depends(require_admin), Depends(require_csrf)])
    protected_api.include_router(auth.protected_router)
    app.include_router(protected_api)

    return app
