import hmac
import json
import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from telstar_backend.core.config import settings
from telstar_backend.core.crypto import encrypt_token
from telstar_backend.oauth.service import (
    TWITCH_PROVIDER,
    OAuthLoginError,
    _revoke_quietly,
    _sha256,
)
from telstar_backend.oauth.twitch import (
    TWITCH_LINK_SCOPES,
    TwitchAuthError,
    TwitchOAuthClient,
    TwitchOAuthError,
    build_authorize_url,
)
from telstar_backend.users.models import OAuthAccount, User

logger = logging.getLogger(__name__)


def _link_state_key(state: str) -> str:
    return f"social:link:twitch:state:{_sha256(state)}"


async def start_twitch_link(*, user: User, redis: Redis) -> tuple[str, str]:
    if not settings.is_twitch_configured:
        raise OAuthLoginError("not_configured")
    state = secrets.token_urlsafe(32)
    browser_nonce = secrets.token_urlsafe(32)
    await redis.set(
        _link_state_key(state),
        json.dumps({"nonce_hash": _sha256(browser_nonce), "user_id": str(user.id)}),
        ex=settings.OAUTH_STATE_TTL_SECONDS,
    )
    url = build_authorize_url(
        state,
        scopes=TWITCH_LINK_SCOPES,
        redirect_uri=settings.TWITCH_LINK_REDIRECT_URI,
        force_verify=True,
    )
    return url, browser_nonce


async def _consume_link_state(
    *, state: str | None, browser_nonce: str | None, redis: Redis
) -> uuid.UUID:
    if not state:
        raise OAuthLoginError("invalid_state")
    raw = await redis.getdel(_link_state_key(state))
    if raw is None:
        raise OAuthLoginError("expired_state")
    data = json.loads(raw)
    if not browser_nonce or not hmac.compare_digest(data["nonce_hash"], _sha256(browser_nonce)):
        raise OAuthLoginError("invalid_state")
    return uuid.UUID(data["user_id"])


async def complete_twitch_link(
    *,
    state: str | None,
    browser_nonce: str | None,
    code: str | None,
    error: str | None,
    db: AsyncSession,
    redis: Redis,
    client: TwitchOAuthClient,
) -> None:
    user_id = await _consume_link_state(state=state, browser_nonce=browser_nonce, redis=redis)
    if error:
        reason = "access_denied" if error == "access_denied" else "authorization_failed"
        raise OAuthLoginError(reason)
    if not code:
        raise OAuthLoginError("invalid_request")

    try:
        tokens = await client.exchange_code_for_tokens(
            code, redirect_uri=settings.TWITCH_LINK_REDIRECT_URI
        )
    except TwitchAuthError as exc:
        raise OAuthLoginError("exchange_failed") from exc
    except TwitchOAuthError as exc:
        raise OAuthLoginError("twitch_unavailable") from exc

    try:
        identity = await client.get_identity(tokens.access_token)

        user = await db.get(User, user_id)
        if user is None or not user.is_active:
            raise OAuthLoginError("account_unavailable")

        account = (
            await db.execute(
                select(OAuthAccount).where(
                    OAuthAccount.provider == TWITCH_PROVIDER,
                    OAuthAccount.provider_user_id == identity.id,
                )
            )
        ).scalar_one_or_none()
        if account is not None and account.user_id != user_id:
            raise OAuthLoginError("already_linked_elsewhere")

        if account is None:
            other = (
                await db.execute(
                    select(OAuthAccount.id).where(
                        OAuthAccount.user_id == user_id,
                        OAuthAccount.provider == TWITCH_PROVIDER,
                    )
                )
            ).scalar_one_or_none()
            if other is not None:
                raise OAuthLoginError("different_twitch_account")
            account = OAuthAccount(
                user_id=user_id,
                provider=TWITCH_PROVIDER,
                provider_user_id=identity.id,
            )
            db.add(account)

        account.provider_login = identity.login
        if identity.email and identity.email_verified:
            account.email = identity.email.strip().lower()
        account.access_token_enc = encrypt_token(tokens.access_token)
        account.refresh_token_enc = (
            encrypt_token(tokens.refresh_token) if tokens.refresh_token else None
        )
        account.token_expires_at = datetime.now(UTC) + timedelta(seconds=tokens.expires_in)
        account.scopes = " ".join(tokens.scopes)

        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            logger.warning("Could not link Twitch account %s: %s", identity.id, exc.orig)
            raise OAuthLoginError("account_conflict") from exc
    except TwitchAuthError as exc:
        await _revoke_quietly(client, tokens.access_token)
        raise OAuthLoginError("exchange_failed") from exc
    except TwitchOAuthError as exc:
        await _revoke_quietly(client, tokens.access_token)
        raise OAuthLoginError("twitch_unavailable") from exc
    except OAuthLoginError:
        await _revoke_quietly(client, tokens.access_token)
        raise
