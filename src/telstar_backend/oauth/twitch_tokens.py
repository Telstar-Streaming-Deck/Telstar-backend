from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import status
from redis.asyncio import Redis
from redis.exceptions import LockError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.core.crypto import (
    TokenDecryptionError,
    decrypt_token,
    encrypt_token,
)
from telstar_backend.core.responses import AppError
from telstar_backend.oauth.service import TWITCH_PROVIDER
from telstar_backend.oauth.twitch import (
    TwitchAuthError,
    TwitchOAuthClient,
    TwitchOAuthError,
)
from telstar_backend.users.models import OAuthAccount

# Early Refresh
REFRESH_MARGIN = timedelta(minutes=5)


@dataclass(frozen=True)
class TwitchAccess:
    access_token: str
    broadcaster_id: str


def _not_enabled() -> AppError:
    return AppError(
        status_code=status.HTTP_409_CONFLICT,
        code="TWITCH_STREAMING_NOT_ENABLED",
        message="Connect Twitch streaming features first.",
    )


def _reauth_required() -> AppError:
    return AppError(
        status_code=status.HTTP_409_CONFLICT,
        code="TWITCH_REAUTH_REQUIRED",
        message="Twitch access has expired. Please reconnect Twitch.",
    )


def _is_fresh(account: OAuthAccount) -> bool:
    return (
        account.token_expires_at is not None
        and account.token_expires_at - REFRESH_MARGIN > datetime.now(UTC)
    )


async def _clear_tokens(account: OAuthAccount, db: AsyncSession) -> None:
    """Twitch no longer accepts our tokens: turn off streaming features, keep the login."""
    account.access_token_enc = None
    account.refresh_token_enc = None
    account.token_expires_at = None
    account.scopes = None
    await db.commit()


async def get_twitch_access(
    *,
    user_id,
    db: AsyncSession,
    redis: Redis,
    client: TwitchOAuthClient,
    force_refresh: bool = False,
) -> TwitchAccess:
    """Return a working Twitch access token for this user, refreshing it if needed."""
    account = (
        await db.execute(
            select(OAuthAccount).where(
                OAuthAccount.user_id == user_id,
                OAuthAccount.provider == TWITCH_PROVIDER,
            )
        )
    ).scalar_one_or_none()
    if account is None or not account.access_token_enc:
        raise _not_enabled()

    try:
        if not force_refresh and _is_fresh(account):
            return TwitchAccess(decrypt_token(account.access_token_enc), account.provider_user_id)

        async with redis.lock(
            f"social:twitch:refresh:{user_id}", timeout=15, blocking_timeout=10
        ):
            await db.refresh(account)
            if not account.access_token_enc:
                raise _not_enabled()
            if not force_refresh and _is_fresh(account):
                return TwitchAccess(
                    decrypt_token(account.access_token_enc), account.provider_user_id
                )
            if not account.refresh_token_enc:
                await _clear_tokens(account, db)
                raise _reauth_required()

            try:
                tokens = await client.refresh_tokens(decrypt_token(account.refresh_token_enc))
            except TwitchAuthError:
                await _clear_tokens(account, db)
                raise _reauth_required() from None
            except TwitchOAuthError as exc:
                raise AppError(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    code="TWITCH_UNAVAILABLE",
                    message="Twitch is not responding. Try again shortly.",
                ) from exc

            account.access_token_enc = encrypt_token(tokens.access_token)
            if tokens.refresh_token:
                account.refresh_token_enc = encrypt_token(tokens.refresh_token)
            account.token_expires_at = datetime.now(UTC) + timedelta(seconds=tokens.expires_in)
            if tokens.scopes:
                account.scopes = " ".join(tokens.scopes)
            await db.commit()
            return TwitchAccess(tokens.access_token, account.provider_user_id)
    except TokenDecryptionError:
        await _clear_tokens(account, db)
        raise _reauth_required() from None
    except LockError as exc:
        raise AppError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="TWITCH_BUSY",
            message="Twitch refresh is in progress. Try again.",
        ) from exc
