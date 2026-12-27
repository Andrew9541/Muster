"""Cryptographic helpers for password hashing, opaque tokens, and constant-time checks."""

import hashlib
import hmac
import secrets
from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Default argon2-cffi configuration uses Argon2id with RFC 9106 recommended settings.
_PASSWORD_HASHER = PasswordHasher()


@lru_cache(maxsize=1)
def _get_dummy_password_hash() -> str:
    """Lazily compute one Argon2id hash so importing this module has no side effects."""
    return _PASSWORD_HASHER.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash, returning False on mismatch."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(password: str) -> None:
    """Run Argon2id verification against a dummy hash to equalize missing-user timing."""
    verify_password(_get_dummy_password_hash(), password)


def needs_rehash(password_hash: str) -> bool:
    """Return True if password_hash uses outdated Argon2 parameters."""
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def generate_opaque_token() -> str:
    """Generate a URL-safe 256-bit random token for sessions or CSRF protection."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Return the hex SHA-256 digest of a high-entropy random token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time over UTF-8 bytes."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
