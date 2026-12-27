"""Command-line administration helpers for the Muster server.

Usage:
    uv run python -m app.cli create-admin [--username admin]
"""

import argparse
import getpass
import sys

from app.core.config import get_settings
from app.core.security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH
from app.db import create_db_engine, create_session_factory
from app.services.auth_service import (
    AdminAlreadyExistsError,
    InvalidPasswordError,
    create_admin_account,
)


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
    return parser


def _cmd_create_admin(username: str) -> int:
    password = getpass.getpass("Admin password: ")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: passwords do not match.", file=sys.stderr)
        return 1
    if len(password) < MIN_PASSWORD_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        print(
            f"Error: password must be between {MIN_PASSWORD_LENGTH} and "
            f"{MAX_PASSWORD_LENGTH} characters.",
            file=sys.stderr,
        )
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


def main(argv: list[str] | None = None) -> int:
    """Entry point for `python -m app.cli`."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "create-admin":
        return _cmd_create_admin(args.username)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
