import asyncio
import hashlib
import hmac
import logging
import secrets
import uuid

from fastapi import Response, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.auth.service import issue_session_tokens
from telstar_backend.core.config import settings
from telstar_backend.core.responses import AppError
from telstar_backend.core.security import hash_password
from telstar_backend.oauth.schemas import OAuthLoginData
from telstar_backend.oauth.twitch import (
    TwitchAuthError,
    TwitchIdentity,
    TwitchOAuthClient,
    TwitchOAuthError,
    build_authorize_url,
)
from telstar_backend.users.models import OAuthAccount, User

logger = logging.getLogger(__name__)

TWITCH_PROVIDER = "twitch"


class OAuthLoginError(Exception):
    """Raised when a social login callback cannot sign the user in."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _state_key(state: str) -> str:
    return f"auth:oauth:twitch:state:{_sha256(state)}"


def _login_code_key(code: str) -> str:
    return f"auth:oauth:login_code:{_sha256(code)}"


async def _unusable_password_hash() -> str:
    return await asyncio.to_thread(hash_password, secrets.token_urlsafe(32))


async def start_twitch_login(*, redis: Redis) -> tuple[str, str]:
    """Create a single-use OAuth state and return (authorize_url, browser_nonce)."""
    if not settings.is_twitch_configured:
        raise OAuthLoginError("not_configured")
    state = secrets.token_urlsafe(32)
    browser_nonce = secrets.token_urlsafe(32)
    await redis.set(
        _state_key(state),
        _sha256(browser_nonce),
        ex=settings.OAUTH_STATE_TTL_SECONDS,
    )
    return build_authorize_url(state), browser_nonce


async def _consume_state(
    *,
    state: str | None,
    browser_nonce: str | None,
    redis: Redis,
) -> None:
    if not state:
        raise OAuthLoginError("invalid_state")
    nonce_hash = await redis.getdel(_state_key(state))
    if nonce_hash is None:
        raise OAuthLoginError("expired_state")
    if not browser_nonce or not hmac.compare_digest(str(nonce_hash), _sha256(browser_nonce)):
        raise OAuthLoginError("invalid_state")


async def _revoke_quietly(client: TwitchOAuthClient, access_token: str) -> None:
    try:
        await client.revoke(access_token)
    except TwitchOAuthError:
        logger.warning("Could not revoke a Twitch access token after login.")


async def _find_or_create_user(*, identity: TwitchIdentity, db: AsyncSession) -> User:
    account = (
        await db.execute(
            select(OAuthAccount).where(
                OAuthAccount.provider == TWITCH_PROVIDER,
                OAuthAccount.provider_user_id == identity.id,
            )
        )
    ).scalar_one_or_none()
    if account is not None:
        user = await db.get(User, account.user_id)
        if user is None:
            raise OAuthLoginError("account_unavailable")
        account.provider_login = identity.login
        if identity.email and identity.email_verified:
            account.email = identity.email.strip().lower()
        await db.commit()
        return user

    if not identity.email or not identity.email_verified:
        raise OAuthLoginError("email_not_verified")
    email = identity.email.strip().lower()

    user = (
        await db.execute(select(User).where(User.email == email))
    ).scalar_one_or_none()
    if user is None:
        user = User(
            id=uuid.uuid4(),
            email=email,
            hashed_password=await _unusable_password_hash(),
            has_password=False,
            is_active=True,
            is_verified=True,
        )
        db.add(user)
        try:
            await db.flush()
        except IntegrityError as exc:
            await db.rollback()
            logger.warning("Could not create user for Twitch login: %s", exc.orig)
            raise OAuthLoginError("account_conflict") from exc
    else:
        linked = (
            await db.execute(
                select(OAuthAccount.id).where(
                    OAuthAccount.user_id == user.id,
                    OAuthAccount.provider == TWITCH_PROVIDER,
                )
            )
        ).scalar_one_or_none()
        if linked is not None:
            raise OAuthLoginError("different_twitch_account")
        if not user.is_verified:
            user.hashed_password = await _unusable_password_hash()
            user.has_password = False
            user.is_verified = True

    db.add(
        OAuthAccount(
            user_id=user.id,
            provider=TWITCH_PROVIDER,
            provider_user_id=identity.id,
            provider_login=identity.login,
            email=email,
        )
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        logger.warning("Could not link Twitch account %s: %s", identity.id, exc.orig)
        raise OAuthLoginError("account_conflict") from exc
    await db.refresh(user)
    return user


async def complete_twitch_login(
    *,
    state: str | None,
    browser_nonce: str | None,
    code: str | None,
    error: str | None,
    db: AsyncSession,
    redis: Redis,
    client: TwitchOAuthClient,
) -> str:
    """Handle the Twitch redirect and return a one-time login code for the frontend."""
    await _consume_state(state=state, browser_nonce=browser_nonce, redis=redis)
    if error:
        reason = "access_denied" if error == "access_denied" else "authorization_failed"
        raise OAuthLoginError(reason)
    if not code:
        raise OAuthLoginError("invalid_request")

    try:
        access_token = await client.exchange_code(code)
    except TwitchAuthError as exc:
        raise OAuthLoginError("exchange_failed") from exc
    except TwitchOAuthError as exc:
        raise OAuthLoginError("twitch_unavailable") from exc

    try:
        identity = await client.get_identity(access_token)
    except TwitchAuthError as exc:
        raise OAuthLoginError("exchange_failed") from exc
    except TwitchOAuthError as exc:
        raise OAuthLoginError("twitch_unavailable") from exc
    finally:
        await _revoke_quietly(client, access_token)

    user = await _find_or_create_user(identity=identity, db=db)
    if not user.is_active:
        raise OAuthLoginError("account_disabled")

    login_code = secrets.token_urlsafe(32)
    await redis.set(
        _login_code_key(login_code),
        str(user.id),
        ex=settings.OAUTH_LOGIN_CODE_TTL_SECONDS,
    )
    return login_code


async def exchange_login_code(
    *,
    code: str,
    db: AsyncSession,
    redis: Redis,
    response: Response,
) -> OAuthLoginData:
    """Swap a one-time login code for a normal Telstar session."""
    user_id_raw = await redis.getdel(_login_code_key(code))
    invalid = AppError(
        status_code=status.HTTP_400_BAD_REQUEST,
        code="INVALID_LOGIN_CODE",
        message="Login code is invalid or expired.",
        details="Please log in again.",
    )
    if user_id_raw is None:
        raise invalid
    try:
        user_id = uuid.UUID(str(user_id_raw))
    except ValueError as exc:
        raise invalid from exc

    user = await db.get(User, user_id)
    if user is None or not user.is_active or not user.is_verified:
        raise invalid

    tokens = issue_session_tokens(
        user_id=user.id,
        token_version=user.token_version,
        response=response,
    )
    return OAuthLoginData(
        access=tokens.access,
        csrf_token=tokens.csrf_token,
        username_required=user.username is None,
    )
