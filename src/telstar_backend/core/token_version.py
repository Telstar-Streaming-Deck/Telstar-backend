import asyncio
import logging
import time
import uuid
from typing import Annotated, Any, Literal

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.core.config import settings
from telstar_backend.core.database import DbSession
from telstar_backend.core.redis import RedisClient
from telstar_backend.core.security import decode_token
from telstar_backend.users.models import User

logger = logging.getLogger(__name__)

_bearer_scheme = HTTPBearer(auto_error=False)

_ACQUIRE_REVOKING_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
return count
"""

_COMMIT_REVOCATION_SCRIPT = """
local current = redis.call('GET', KEYS[1])
local new_tv = tonumber(ARGV[1])
if (not current) or (new_tv > tonumber(current)) then
    redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
end
local remaining = redis.call('DECR', KEYS[2])
if remaining <= 0 then
    redis.call('DEL', KEYS[2])
end
return remaining
"""

_RELEASE_REVOKING_SCRIPT = """
local remaining = redis.call('DECR', KEYS[1])
if remaining <= 0 then
    redis.call('DEL', KEYS[1])
end
return remaining
"""


class TokenAuthError(Exception):
    """Raised when a JWT fails signature, claim, or token_version checks."""


class TokenRevocationInProgressError(Exception):
    """Raised when a user's revocation lock stays active beyond the wait cap."""


def _tv_key(user_id: uuid.UUID) -> str:
    return f"auth:tv:{user_id}"


def _revoking_key(user_id: uuid.UUID) -> str:
    return f"auth:revoking:{user_id}"


def _is_revoking(raw_value: str | None) -> bool:
    if raw_value is None:
        return False
    try:
        return int(raw_value) > 0
    except ValueError:
        return True


async def _read_cached_version(
    redis: Redis,
    user_id: uuid.UUID,
) -> tuple[int | None, bool]:
    """Read cached token_version, throttling briefly while a revocation is in flight.

    Returns (cached_version, redis_healthy).
    """
    tv_key = _tv_key(user_id)
    revoking_key = _revoking_key(user_id)
    deadline = time.monotonic() + settings.TOKEN_REVOCATION_WAIT_TIMEOUT_SECONDS
    delay = 0.002

    try:
        cached_raw, revoking_raw = await redis.mget(tv_key, revoking_key)
        while _is_revoking(revoking_raw):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TokenRevocationInProgressError(
                    "Token revocation is still in progress."
                )
            await asyncio.sleep(min(delay, remaining))
            delay = min(delay * 2, 0.025)
            cached_raw, revoking_raw = await redis.mget(tv_key, revoking_key)
    except RedisError:
        logger.warning("Redis unavailable reading token version for user %s", user_id)
        return None, False

    if cached_raw is None:
        return None, True
    try:
        return int(cached_raw), True
    except ValueError:
        return None, True


async def _cache_version_if_absent(
    redis: Redis,
    user_id: uuid.UUID,
    token_version: int,
) -> None:
    """Populate Redis cache on DB miss using NX so newer revocations are never overwritten."""
    try:
        await redis.set(
            _tv_key(user_id),
            str(token_version),
            ex=settings.TOKEN_VERSION_CACHE_TTL_SECONDS,
            nx=True,
        )
    except RedisError:
        logger.warning("Redis unavailable caching token version for user %s", user_id)


async def _fetch_user_auth_state(
    db: AsyncSession,
    user_id: uuid.UUID,
) -> tuple[int, bool] | None:
    stmt = select(User.token_version, User.is_active).where(User.id == user_id)
    row = (await db.execute(stmt)).one_or_none()
    if row is None:
        return None
    return int(row.token_version), bool(row.is_active)


async def verify_token(
    token: str,
    expected_type: Literal["access", "refresh"],
    db: AsyncSession,
    redis: Redis,
) -> dict[str, Any]:
    """Decode a JWT and verify its `tv` claim via Redis cache-aside with DB fallback."""
    try:
        payload = decode_token(token, expected_type=expected_type)
        user_id = uuid.UUID(payload["sub"])
    except (jwt.PyJWTError, ValueError) as exc:
        raise TokenAuthError("Invalid or expired token.") from exc

    token_tv: int = payload["tv"]
    cached_tv, redis_healthy = await _read_cached_version(redis, user_id)

    if cached_tv is not None:
        if token_tv != cached_tv:
            raise TokenAuthError("Token has been revoked.")
        return payload

    state = await _fetch_user_auth_state(db, user_id)
    if state is None:
        raise TokenAuthError("User not found.")

    db_tv, is_active = state
    if not is_active:
        raise TokenAuthError("User account is inactive.")

    if redis_healthy:
        await _cache_version_if_absent(redis, user_id, db_tv)

    if token_tv != db_tv:
        raise TokenAuthError("Token has been revoked.")

    return payload


async def revoke_user_tokens(
    user_id: uuid.UUID,
    db: AsyncSession,
    redis: Redis,
) -> int:
    """Atomically increment user token_version in DB and update Redis without race gaps."""
    tv_key = _tv_key(user_id)
    revoking_key = _revoking_key(user_id)
    lock_acquired = False

    try:
        await redis.eval(
            _ACQUIRE_REVOKING_SCRIPT,
            1,
            revoking_key,
            settings.TOKEN_REVOCATION_LOCK_TTL_SECONDS,
        )
        lock_acquired = True
    except RedisError:
        logger.warning("Redis unavailable acquiring revocation gate for user %s", user_id)

    db_committed = False
    try:
        stmt = (
            update(User)
            .where(User.id == user_id)
            .values(token_version=User.token_version + 1)
            .returning(User.token_version)
        )
        new_version = (await db.execute(stmt)).scalar_one_or_none()
        if new_version is None:
            await db.rollback()
            raise ValueError(f"User {user_id} not found.")
        await db.commit()
        db_committed = True

        try:
            await redis.eval(
                _COMMIT_REVOCATION_SCRIPT,
                2,
                tv_key,
                revoking_key,
                int(new_version),
                settings.TOKEN_VERSION_CACHE_TTL_SECONDS,
            )
        except RedisError:
            logger.warning(
                "Redis unavailable committing token version %s for user %s",
                new_version,
                user_id,
            )
        return int(new_version)
    finally:
        if lock_acquired and not db_committed:
            try:
                await redis.eval(_RELEASE_REVOKING_SCRIPT, 1, revoking_key)
            except RedisError:
                logger.warning(
                    "Redis unavailable releasing revocation gate for user %s", user_id
                )


async def require_valid_access_payload(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: DbSession,
    redis: RedisClient,
) -> dict[str, Any]:
    """FastAPI dependency validating Bearer access tokens using Redis cache-aside."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return await verify_token(
            credentials.credentials,
            expected_type="access",
            db=db,
            redis=redis,
        )
    except TokenRevocationInProgressError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication state is updating; please retry.",
            headers={"Retry-After": "1"},
        ) from exc
    except TokenAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


async def get_current_user(
    payload: Annotated[dict[str, Any], Depends(require_valid_access_payload)],
    db: DbSession,
) -> User:
    """FastAPI dependency returning the authenticated, active, verified User."""
    user_id = uuid.UUID(payload["sub"])
    user = await db.get(User, user_id)
    if (
        user is None
        or not user.is_active
        or not user.is_verified
        or user.token_version != payload["tv"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


VerifiedAccessPayload = Annotated[dict[str, Any], Depends(require_valid_access_payload)]
CurrentUser = Annotated[User, Depends(get_current_user)]
