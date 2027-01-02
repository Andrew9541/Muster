"""Command-line administration and server helpers for the Muster server.

Usage:
    uv run python -m app.cli create-admin [--username admin]
    uv run python -m app.cli reset-admin-password
    uv run python -m app.cli serve
"""

import argparse
import getpass
import sys
from pathlib import Path

from alembic.config import Config as AlembicConfig
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory

from app.core.config import get_settings, is_loopback_host
from app.core.security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH
from app.db import create_db_engine, create_session_factory
from app.main import create_app
from app.services.auth_service import (
    AdminAlreadyExistsError,
    AdminNotFoundError,
    InvalidPasswordError,
    create_admin_account,
    reset_admin_password,
)

ALEMBIC_INI_PATH = Path(__file__).resolve().parents[1] / "alembic.ini"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="muster-server")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser(
        "create-admin",
        help="Create the single admin account (prompts interactively for the password).",
    )
    create_parser.add_argument(
        "--username",
        default="admin",
        help="Username for the admin account (default: admin).",
    )
    subparsers.add_parser(
        "reset-admin-password",
        help="Reset the admin password and revoke all active sessions (prompts interactively).",
    )
    subparsers.add_parser(
        "serve",
        help="Start the Muster HTTP server using validated MUSTER_* settings.",
    )
    return parser


def _prompt_new_password(prompt: str = "Admin password: ") -> str | None:
    password = getpass.getpass(prompt)
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: passwords do not match.", file=sys.stderr)
        return None
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        print(
            f"Error: password must be between {MIN_PASSWORD_LENGTH} and "
            f"{MAX_PASSWORD_LENGTH} characters.",
            file=sys.stderr,
        )
        return None
    return password


def _cmd_create_admin(username: str) -> int:
    password = _prompt_new_password("Admin password: ")
    if password is None:
        return 1

    settings = get_settings()
    engine = create_db_engine(settings.resolved_database_url)
    try:
        session_factory = create_session_factory(engine)
        with session_factory() as db:
            user = create_admin_account(db, username=username, password=password)
        print(f"Created admin account '{user.username}' (id={user.id}).")
        return 0
    except (AdminAlreadyExistsError, InvalidPasswordError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


def _cmd_reset_admin_password() -> int:
    password = _prompt_new_password("New admin password: ")
    if password is None:
        return 1

    settings = get_settings()
    engine = create_db_engine(settings.resolved_database_url)
    try:
        session_factory = create_session_factory(engine)
        with session_factory() as db:
            user = reset_admin_password(db, password=password)
        print(f"Reset password for admin account '{user.username}' and revoked active sessions.")
        return 0
    except (AdminNotFoundError, InvalidPasswordError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


def _check_database_at_head(database_url: str) -> str | None:
    """Return an error message if database_url is not at the latest Alembic head."""
    alembic_cfg = AlembicConfig(str(ALEMBIC_INI_PATH))
    script = ScriptDirectory.from_config(alembic_cfg)
    expected_heads = set(script.get_heads())

    engine = create_db_engine(database_url)
    try:
        with engine.connect() as conn:
            context = MigrationContext.configure(conn)
            current_heads = set(context.get_current_heads())
    finally:
        engine.dispose()

    if current_heads == expected_heads:
        return None

    expected_str = ", ".join(sorted(expected_heads)) or "none"
    if not current_heads:
        return (
            f"Database has not been migrated (expected revision {expected_str}). "
            "Run: uv run alembic upgrade head"
        )
    current_str = ", ".join(sorted(current_heads))
    return (
        f"Database revision ({current_str}) is not at the latest head ({expected_str}). "
        "Run: uv run alembic upgrade head"
    )


def _cmd_serve() -> int:
    try:
        import uvicorn
    except ImportError:
        print(
            "Error: uvicorn is not installed. Add it to the server dependencies to run 'serve'.",
            file=sys.stderr,
        )
        return 1

    settings = get_settings()
    migration_error = _check_database_at_head(settings.resolved_database_url)
    if migration_error is not None:
        print(f"Error: {migration_error}", file=sys.stderr)
        return 1

    if not is_loopback_host(settings.host):
        print(
            f"WARNING: Binding to non-loopback address {settings.host}:{settings.port}. "
            "Only expose Muster on a trusted private network (for example, Tailscale).",
            file=sys.stderr,
        )

    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        proxy_headers=False,
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point for `python -m app.cli`."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "create-admin":
        return _cmd_create_admin(args.username)
    if args.command == "reset-admin-password":
        return _cmd_reset_admin_password()
    if args.command == "serve":
        return _cmd_serve()
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
