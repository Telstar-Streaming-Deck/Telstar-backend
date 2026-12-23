import asyncio
import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import BackgroundTasks, Response, status
from redis.asyncio import Redis
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.auth.schemas import AccessTokenData, OtpVerifyData
from telstar_backend.core.config import settings
from telstar_backend.core.csrf import clear_auth_cookies, set_auth_cookies
from telstar_backend.core.email import EmailService, OtpPurpose
from telstar_backend.core.responses import AppError
from telstar_backend.core.security import (
    create_access_token,
    create_refresh_token,
    hash_password,
    verify_password,
)
from telstar_backend.core.token_version import revoke_user_tokens
from telstar_backend.users.models import User

logger = logging.getLogger(__name__)

_DUMMY_PASSWORD_HASH = hash_password("telstar-dummy-timing-guard")

_STORE_OTP_SCRIPT = """
local cd_ttl = redis.call('TTL', KEYS[2])
if cd_ttl and cd_ttl > 0 then
    return cd_ttl
end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'code_hash', ARGV[1], 'attempts_left', ARGV[2])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
redis.call('SET', KEYS[2], '1', 'EX', tonumber(ARGV[4]))
return 0
"""

_VERIFY_OTP_SCRIPT = """
local key = KEYS[1]
local submitted_hash = ARGV[1]
local stored_hash = redis.call('HGET', key, 'code_hash')
if not stored_hash then
    return {-1, 0}
end
local attempts = tonumber(redis.call('HGET', key, 'attempts_left') or '0')
if attempts <= 0 then
    redis.call('DEL', key)
    return {-2, 0}
end
if stored_hash == submitted_hash then
    redis.call('DEL', key)
    return {1, attempts}
end
local remaining = redis.call('HINCRBY', key, 'attempts_left', -1)
if remaining <= 0 then
    redis.call('DEL', key)
    return {-2, 0}
end
return {0, remaining}
"""


def _otp_data_key(purpose: OtpPurpose, user_id: uuid.UUID) -> str:
    return f"auth:otp:data:{purpose}:{user_id}"


def _otp_cooldown_key(purpose: OtpPurpose, user_id: uuid.UUID) -> str:
    return f"auth:otp:cooldown:{purpose}:{user_id}"


def _anon_otp_cooldown_key(
    purpose: OtpPurpose,
    lookup_kind: str,
    lookup_value: uuid.UUID | str,
) -> str:
    ident_hash = hashlib.sha256(f"{lookup_kind}:{lookup_value}".encode()).hexdigest()
    return f"auth:otp:cooldown:anon:{purpose}:{ident_hash}"


async def _enforce_anon_otp_cooldown(
    *,
    purpose: OtpPurpose,
    lookup_kind: str,
    lookup_value: uuid.UUID | str,
    redis: Redis,
) -> None:
    """Enforce the same 60s cooldown on non-existent or ineligible identifiers."""
    anon_key = _anon_otp_cooldown_key(purpose, lookup_kind, lookup_value)
    acquired = await redis.set(
        anon_key,
        "1",
        ex=settings.OTP_COOLDOWN_SECONDS,
        nx=True,
    )
    if not acquired:
        ttl = await redis.ttl(anon_key)
        wait_seconds = (
            max(1, int(ttl))
            if ttl is not None and ttl > 0
            else settings.OTP_COOLDOWN_SECONDS
        )
        raise AppError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="OTP_COOLDOWN",
            message="Please wait before requesting another OTP.",
            details=f"Retry after {wait_seconds} second(s).",
            headers={"Retry-After": str(wait_seconds)},
        )


def _reset_token_key(raw_token: str) -> str:
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return f"auth:pwd_reset:{token_hash}"


def _hash_otp(purpose: OtpPurpose, user_id: uuid.UUID, otp: str) -> str:
    secret = settings.JWT_SECRET_KEY.encode("utf-8")
    msg = f"otp-v1:{purpose}:{user_id}:{otp}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


async def find_user_by_lookup(
    db: AsyncSession,
    kind: str,
    value: uuid.UUID | str,
) -> User | None:
    """Fetch a user by `id`, normalized `email`, or `username`."""
    if kind == "id":
        stmt = select(User).where(User.id == value)
    elif kind == "email":
        stmt = select(User).where(User.email == value)
    else:
        stmt = select(User).where(User.username == value)
    return (await db.execute(stmt)).scalar_one_or_none()


async def find_user_by_login_identifier(
    db: AsyncSession,
    identifier: str,
) -> User | None:
    """Fetch a user by email (if `@` present) or username."""
    cleaned = identifier.strip()
    if "@" in cleaned:
        stmt = select(User).where(User.email == cleaned.lower())
    else:
        stmt = select(User).where(User.username == cleaned)
    return (await db.execute(stmt)).scalar_one_or_none()


def issue_session_tokens(
    *,
    user_id: uuid.UUID,
    token_version: int,
    response: Response,
) -> AccessTokenData:
    """Create access/refresh tokens, set auth cookies, and return body token data."""
    access_token, _ = create_access_token(str(user_id), token_version=token_version)
    refresh_token, refresh_jti = create_refresh_token(str(user_id), token_version=token_version)
    csrf_token = set_auth_cookies(response, refresh_token, refresh_jti)
    return AccessTokenData(access=access_token, csrf_token=csrf_token)


async def _send_otp_background(
    *,
    email_service: EmailService,
    to_email: str,
    otp: str,
    purpose: OtpPurpose,
) -> None:
    """Send an OTP email in a FastAPI background task, logging any delivery failure."""
    try:
        await email_service.send_otp_email(to_email=to_email, otp=otp, purpose=purpose)
    except Exception:
        logger.exception("Background OTP email delivery failed for %s (%s)", to_email, purpose)


async def send_otp_for_user(
    *,
    user: User,
    purpose: OtpPurpose,
    redis: Redis,
    email_service: EmailService,
    background_tasks: BackgroundTasks,
) -> None:
    """Generate a 6-digit OTP, enforce 60s cooldown / 5m TTL, and queue SMTP delivery."""
    cooldown_key = _otp_cooldown_key(purpose, user.id)
    otp = f"{secrets.randbelow(1_000_000):06d}"
    otp_hash = _hash_otp(purpose, user.id, otp)
    data_key = _otp_data_key(purpose, user.id)

    cooldown_ttl = int(
        await redis.eval(
            _STORE_OTP_SCRIPT,
            2,
            data_key,
            cooldown_key,
            otp_hash,
            settings.OTP_MAX_ATTEMPTS,
            settings.OTP_TTL_SECONDS,
            settings.OTP_COOLDOWN_SECONDS,
        )
    )
    if cooldown_ttl > 0:
        raise AppError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="OTP_COOLDOWN",
            message="Please wait before requesting another OTP.",
            details=f"Retry after {cooldown_ttl} second(s).",
            headers={"Retry-After": str(cooldown_ttl)},
        )

    background_tasks.add_task(
        _send_otp_background,
        email_service=email_service,
        to_email=user.email,
        otp=otp,
        purpose=purpose,
    )


async def register_user(
    *,
    email: str,
    password: str,
    db: AsyncSession,
    redis: Redis,
    email_service: EmailService,
    background_tasks: BackgroundTasks,
) -> User:
    """Create an unverified user account and queue the initial verification OTP email."""
    normalized_email = email.strip().lower()

    existing = (
        await db.execute(select(User.id).where(User.email == normalized_email))
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            code="EMAIL_ALREADY_EXISTS",
            message="Email is already registered.",
        )

    hashed_pw = await asyncio.to_thread(hash_password, password)
    user = User(
        email=normalized_email,
        hashed_password=hashed_pw,
        is_active=True,
        is_verified=False,
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            code="EMAIL_ALREADY_EXISTS",
            message="Email is already registered.",
        ) from exc
    await db.refresh(user)

    await send_otp_for_user(
        user=user,
        purpose="verify_email",
        redis=redis,
        email_service=email_service,
        background_tasks=background_tasks,
    )
    return user


async def authenticate_user(
    *,
    identifier: str,
    password: str,
    db: AsyncSession,
) -> User:
    """Validate credentials and ensure the user account is active and verified."""
    user = await find_user_by_login_identifier(db, identifier)
    password_hash = user.hashed_password if user is not None else _DUMMY_PASSWORD_HASH
    valid = await asyncio.to_thread(verify_password, password, password_hash)

    if user is None or not valid:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            message="Invalid credentials.",
        )
    if not user.is_active:
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="ACCOUNT_DISABLED",
            message="User account is disabled.",
        )
    if not user.is_verified:
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="EMAIL_NOT_VERIFIED",
            message="Email address is not verified.",
        )
    return user


async def request_otp(
    *,
    lookup_kind: str,
    lookup_value: uuid.UUID | str,
    purpose: OtpPurpose,
    db: AsyncSession,
    redis: Redis,
    email_service: EmailService,
    background_tasks: BackgroundTasks,
) -> None:
    """Send an OTP if an eligible user exists; apply identical cooldowns to hide existence."""
    user = await find_user_by_lookup(db, lookup_kind, lookup_value)
    if (
        user is None
        or (purpose == "verify_email" and user.is_verified)
        or (purpose == "password_reset" and (not user.is_active or not user.is_verified))
    ):
        await _enforce_anon_otp_cooldown(
            purpose=purpose,
            lookup_kind=lookup_kind,
            lookup_value=lookup_value,
            redis=redis,
        )
        return

    await send_otp_for_user(
        user=user,
        purpose=purpose,
        redis=redis,
        email_service=email_service,
        background_tasks=background_tasks,
    )


def _invalid_otp_error() -> AppError:
    return AppError(
        status_code=status.HTTP_400_BAD_REQUEST,
        code="INVALID_OTP",
        message="Invalid or expired OTP.",
    )


async def verify_otp(
    *,
    lookup_kind: str,
    lookup_value: uuid.UUID | str,
    purpose: OtpPurpose,
    otp: str,
    db: AsyncSession,
    redis: Redis,
    response: Response,
) -> OtpVerifyData:
    """Verify a 6-digit OTP atomically (5 max attempts) and perform the purpose action."""
    user = await find_user_by_lookup(db, lookup_kind, lookup_value)
    if user is None:
        raise _invalid_otp_error()

    if purpose == "verify_email" and user.is_verified:
        raise _invalid_otp_error()
    if purpose == "password_reset" and (not user.is_active or not user.is_verified):
        raise _invalid_otp_error()

    submitted_hash = _hash_otp(purpose, user.id, otp)
    result_code, remaining = await redis.eval(
        _VERIFY_OTP_SCRIPT,
        1,
        _otp_data_key(purpose, user.id),
        submitted_hash,
    )

    if int(result_code) == -1:
        raise _invalid_otp_error()
    if int(result_code) == -2:
        raise AppError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="OTP_MAX_ATTEMPTS",
            message="Maximum OTP verification attempts exceeded.",
            details="Please request a new OTP.",
        )
    if int(result_code) == 0:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_OTP",
            message="Invalid OTP.",
            details=f"Incorrect OTP. {int(remaining)} attempt(s) remaining.",
        )

    if purpose == "verify_email":
        user.is_verified = True
        await db.commit()
        if not user.is_active:
            raise AppError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="ACCOUNT_DISABLED",
                message="User account is disabled.",
            )
        tokens = issue_session_tokens(
            user_id=user.id,
            token_version=user.token_version,
            response=response,
        )
        return OtpVerifyData(
            verified=True,
            reset_token=None,
            access=tokens.access,
            csrf_token=tokens.csrf_token,
        )

    raw_reset_token = secrets.token_urlsafe(32)
    await redis.set(
        _reset_token_key(raw_reset_token),
        str(user.id),
        ex=settings.PASSWORD_RESET_TOKEN_TTL_SECONDS,
    )
    return OtpVerifyData(verified=True, reset_token=raw_reset_token)


async def reset_password(
    *,
    reset_token: str,
    new_password: str,
    db: AsyncSession,
    redis: Redis,
) -> None:
    """Consume a single-use reset token, update password, and revoke existing sessions."""
    user_id_raw = await redis.getdel(_reset_token_key(reset_token))
    if user_id_raw is None:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_RESET_TOKEN",
            message="Invalid or expired password reset token.",
        )

    try:
        user_id = uuid.UUID(user_id_raw)
    except ValueError as exc:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_RESET_TOKEN",
            message="Invalid or expired password reset token.",
        ) from exc

    user = await db.get(User, user_id)
    if user is None or not user.is_active or not user.is_verified:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_RESET_TOKEN",
            message="Invalid or expired password reset token.",
        )

    user.hashed_password = await asyncio.to_thread(hash_password, new_password)
    user.has_password = True
    await db.commit()
    await revoke_user_tokens(user.id, db, redis)


async def change_password(
    *,
    user: User,
    old_password: str,
    new_password: str,
    db: AsyncSession,
    redis: Redis,
    response: Response,
) -> AccessTokenData:
    """Verify current password, update password, revoke old tokens, and rotate current session."""
    valid = await asyncio.to_thread(verify_password, old_password, user.hashed_password)
    if not valid:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_PASSWORD",
            message="Current password is incorrect.",
        )
    if old_password == new_password:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="PASSWORD_UNCHANGED",
            message="New password must differ from current password.",
        )

    user.hashed_password = await asyncio.to_thread(hash_password, new_password)
    user.has_password = True
    await db.commit()
    new_tv = await revoke_user_tokens(user.id, db, redis)
    return issue_session_tokens(user_id=user.id, token_version=new_tv, response=response)


async def refresh_session(
    *,
    refresh_payload: dict[str, object],
    db: AsyncSession,
    response: Response,
) -> AccessTokenData:
    """Validate active/verified user from refresh payload and issue fresh tokens."""
    user_id = uuid.UUID(str(refresh_payload["sub"]))
    user = await db.get(User, user_id)
    if (
        user is None
        or not user.is_active
        or not user.is_verified
        or user.token_version != refresh_payload["tv"]
    ):
        clear_auth_cookies(response)
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_REFRESH_TOKEN",
            message="Could not validate refresh session.",
        )
    return issue_session_tokens(
        user_id=user.id,
        token_version=user.token_version,
        response=response,
    )


async def logout_user(
    *,
    refresh_payload: dict[str, object],
    db: AsyncSession,
    redis: Redis,
    response: Response,
) -> None:
    """Revoke all user tokens via token_version increment and clear auth cookies."""
    user_id = uuid.UUID(str(refresh_payload["sub"]))
    try:
        await revoke_user_tokens(user_id, db, redis)
    finally:
        clear_auth_cookies(response)


def _username_taken_error() -> AppError:
    return AppError(
        status_code=status.HTTP_409_CONFLICT,
        code="USERNAME_TAKEN",
        message="Username is already taken.",
    )


async def is_username_available(*, username: str, db: AsyncSession) -> bool:
    """Return True if no account uses `username`."""
    existing = (
        await db.execute(select(User.id).where(User.username == username.strip()))
    ).scalar_one_or_none()
    return existing is None


async def set_username(
    *,
    user: User,
    username: str,
    db: AsyncSession,
) -> User:
    """Set the username for an account that does not have one yet."""
    if user.username is not None:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            code="USERNAME_ALREADY_SET",
            message="Username is already set.",
            details="Use the change username endpoint to update it.",
        )

    cleaned = username.strip()
    if not await is_username_available(username=cleaned, db=db):
        raise _username_taken_error()

    user.username = cleaned
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise _username_taken_error() from exc
    await db.refresh(user)
    return user


async def change_username(
    *,
    user: User,
    new_username: str,
    db: AsyncSession,
) -> User:
    """Update username subject to a dedicated 60-day cooldown via `username_changed_at`."""
    if user.username is None:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="USERNAME_NOT_SET",
            message="Username is not set yet.",
            details="Set a username first.",
        )

    cleaned = new_username.strip()
    if cleaned == user.username:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="USERNAME_UNCHANGED",
            message="New username must differ from current username.",
        )

    now = datetime.now(UTC)
    if user.username_changed_at is not None:
        next_allowed = user.username_changed_at + timedelta(
            days=settings.USERNAME_CHANGE_COOLDOWN_DAYS
        )
        if now < next_allowed:
            raise AppError(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="USERNAME_COOLDOWN",
                message="Username was changed recently.",
                details=f"You can change your username again after {next_allowed.isoformat()}.",
            )

    if not await is_username_available(username=cleaned, db=db):
        raise _username_taken_error()

    user.username = cleaned
    user.username_changed_at = now
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise _username_taken_error() from exc
    await db.refresh(user)
    return user


async def cleanup_unverified_users(db: AsyncSession) -> int:
    """Delete unverified accounts older than `UNVERIFIED_USER_TTL_MINUTES`."""
    cutoff = datetime.now(UTC) - timedelta(minutes=settings.UNVERIFIED_USER_TTL_MINUTES)
    stmt = delete(User).where(User.is_verified.is_(False), User.created_at < cutoff)
    result = await db.execute(stmt)
    await db.commit()
    return int(result.rowcount or 0)
