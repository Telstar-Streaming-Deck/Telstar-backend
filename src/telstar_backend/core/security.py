import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from pwdlib import PasswordHash

from telstar_backend.core.config import settings

password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Hash a plain-text password using Argon2."""
    return password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against its stored hash."""
    return password_hash.verify(plain_password, hashed_password)


def _create_token(
    subject: str,
    token_type: Literal["access", "refresh"],
    expires_delta: timedelta,
    token_version: int,
    jti: str | None = None,
) -> tuple[str, str]:
    if isinstance(token_version, bool) or not isinstance(token_version, int) or token_version < 0:
        raise ValueError("token_version must be a non-negative integer.")

    now = datetime.now(UTC)
    token_jti = jti or str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": subject,
        "type": token_type,
        "tv": token_version,
        "jti": token_jti,
        "iat": now,
        "exp": now + expires_delta,
    }
    encoded = jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )
    return encoded, token_jti


def create_access_token(
    subject: str,
    token_version: int,
    jti: str | None = None,
) -> tuple[str, str]:
    """Create a signed JWT access token and return (token, jti)."""
    return _create_token(
        subject=subject,
        token_type="access",
        expires_delta=timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        token_version=token_version,
        jti=jti,
    )


def create_refresh_token(
    subject: str,
    token_version: int,
    jti: str | None = None,
) -> tuple[str, str]:
    """Create a signed JWT refresh token and return (token, jti)."""
    return _create_token(
        subject=subject,
        token_type="refresh",
        expires_delta=timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        token_version=token_version,
        jti=jti,
    )


def decode_token(
    token: str,
    expected_type: Literal["access", "refresh"] | None = None,
) -> dict[str, Any]:
    """Decode and validate a JWT token, raising jwt.PyJWTError on failure."""
    payload: dict[str, Any] = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
    )
    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject:
        raise jwt.InvalidTokenError("Missing or invalid subject claim.")

    token_type = payload.get("type")
    if expected_type is not None and token_type != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type.")

    token_version = payload.get("tv")
    if (
        isinstance(token_version, bool)
        or not isinstance(token_version, int)
        or token_version < 0
    ):
        raise jwt.InvalidTokenError("Missing or invalid tv claim.")

    return payload
