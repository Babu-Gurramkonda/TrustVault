"""Cryptographic helpers for Argon2id password hashing and opaque session/CSRF tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id is the default Type.ID in argon2-cffi.
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def sha256_hex(raw_value: str) -> str:
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def generate_token_pair() -> tuple[str, str]:
    """Return (raw_token_for_client, sha256_hex_for_db)."""
    raw = secrets.token_urlsafe(32)
    return raw, sha256_hex(raw)


def verify_csrf_token(raw_csrf: str | None, expected_csrf_hash: str) -> bool:
    if not raw_csrf:
        return False
    actual_hash = sha256_hex(raw_csrf)
    return hmac.compare_digest(actual_hash, expected_csrf_hash)
