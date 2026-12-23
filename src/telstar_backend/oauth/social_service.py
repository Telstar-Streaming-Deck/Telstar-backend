import logging

from fastapi import status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.core.crypto import TokenDecryptionError, decrypt_token
from telstar_backend.core.responses import AppError
from telstar_backend.oauth.google_service import GOOGLE_PROVIDER
from telstar_backend.oauth.schemas import SocialAccountData, SocialAccountsData
from telstar_backend.oauth.service import TWITCH_PROVIDER, _revoke_quietly
from telstar_backend.oauth.twitch import TwitchOAuthClient
from telstar_backend.users.models import OAuthAccount, User

logger = logging.getLogger(__name__)


SUPPORTED_PROVIDERS: tuple[str, ...] = (TWITCH_PROVIDER, GOOGLE_PROVIDER)

LOGIN_PROVIDERS: frozenset[str] = frozenset({TWITCH_PROVIDER, GOOGLE_PROVIDER})


async def _user_accounts(user: User, db: AsyncSession) -> list[OAuthAccount]:
    result = await db.execute(select(OAuthAccount).where(OAuthAccount.user_id == user.id))
    return list(result.scalars().all())


async def list_social_accounts(*, user: User, db: AsyncSession) -> SocialAccountsData:
    by_provider = {a.provider: a for a in await _user_accounts(user, db)}
    items: list[SocialAccountData] = []
    for provider in SUPPORTED_PROVIDERS:
        account = by_provider.get(provider)
        items.append(
            SocialAccountData(
                provider=provider,
                connected=account is not None,
                provider_login=account.provider_login if account else None,
                email=account.email if account else None,
                can_login=provider in LOGIN_PROVIDERS,
                streaming_enabled=bool(account and account.access_token_enc),
                scopes=account.scopes.split() if account and account.scopes else [],
                connected_at=account.created_at if account else None,
            )
        )
    return SocialAccountsData(has_password=user.has_password, accounts=items)


async def unlink_social_account(
    *,
    user: User,
    provider: str,
    db: AsyncSession,
    twitch_client: TwitchOAuthClient,
) -> None:
    if provider not in SUPPORTED_PROVIDERS:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="UNSUPPORTED_PROVIDER",
            message="This provider is not supported.",
        )

    accounts = await _user_accounts(user, db)
    target = next((a for a in accounts if a.provider == provider), None)
    if target is None:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_LINKED",
            message="This account is not connected.",
        )

    if provider in LOGIN_PROVIDERS:
        other_logins = [a for a in accounts if a.provider in LOGIN_PROVIDERS and a is not target]
        if not user.has_password and not other_logins:
            raise AppError(
                status_code=status.HTTP_409_CONFLICT,
                code="LAST_LOGIN_METHOD",
                message="Set a password before disconnecting your only login method.",
            )

    access_token_enc = target.access_token_enc
    await db.delete(target)
    await db.commit()

    if provider == TWITCH_PROVIDER and access_token_enc:
        try:
            await _revoke_quietly(twitch_client, decrypt_token(access_token_enc))
        except TokenDecryptionError:
            logger.warning("Could not decrypt Twitch token for user %s during unlink.", user.id)

async def revoke_streaming_access(
    *,
    user: User,
    provider: str,
    db: AsyncSession,
    twitch_client: TwitchOAuthClient,
) -> None:
    """Remove stored API tokens but keep the account connected for login."""
    accounts = await _user_accounts(user, db)
    target = next((a for a in accounts if a.provider == provider), None)
    if target is None or not target.access_token_enc:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="STREAMING_NOT_ENABLED",
            message="Streaming features are not enabled for this account.",
        )

    access_token_enc = target.access_token_enc
    target.access_token_enc = None
    target.refresh_token_enc = None
    target.token_expires_at = None
    target.scopes = None
    await db.commit()

    if provider == TWITCH_PROVIDER:
        try:
            await _revoke_quietly(twitch_client, decrypt_token(access_token_enc))
        except TokenDecryptionError:
            logger.warning("Could not decrypt Twitch token for user %s during revoke.", user.id)
