"""Authentication primitives: Argon2id password hashing, short-lived JWT access tokens, rotating refresh tokens."""

from __future__ import annotations

import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from nexus.config import Settings

log = logging.getLogger(__name__)
_hasher = PasswordHasher()  # Argon2id with library-recommended parameters
_EPHEMERAL_SECRET = secrets.token_urlsafe(48)
_warned = False


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _hasher.verify(hashed, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def validate_password_strength(password: str) -> None:
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    classes = sum(
        any(f(c) for c in password)
        for f in (str.islower, str.isupper, str.isdigit, lambda c: not c.isalnum())
    )
    if classes < 3:
        raise ValueError("password must mix at least three of: lowercase, uppercase, digits, symbols")


def _secret(settings: Settings) -> str:
    global _warned
    secret = settings.jwt_secret.get_secret_value()
    if secret:
        return secret
    if not _warned:
        log.warning("NEXUS_JWT_SECRET not set: using an ephemeral per-process secret (development only)")
        _warned = True
    return _EPHEMERAL_SECRET


def create_access_token(settings: Settings, user_id: str, tenant_id: str, role: str) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": user_id,
        "tid": tenant_id,
        "role": role,
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "jti": secrets.token_hex(8),
    }
    return jwt.encode(payload, _secret(settings), algorithm=settings.jwt_algorithm)


def decode_access_token(settings: Settings, token: str) -> dict[str, Any]:
    payload = jwt.decode(
        token,
        _secret(settings),
        algorithms=[settings.jwt_algorithm],
        options={"require": ["exp", "sub", "tid", "role", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("not an access token")
    return dict(payload)


def new_refresh_token() -> tuple[str, str]:
    """Returns (opaque token for the client, sha256 hash to store)."""
    token = secrets.token_urlsafe(48)
    return token, hash_refresh_token(token)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
