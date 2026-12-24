from urllib.parse import urlencode

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from telstar_backend.core.config import settings
from telstar_backend.core.database import DbSession
from telstar_backend.core.redis import RedisClient
from telstar_backend.core.responses import AppError, SuccessResponse, success_response
from telstar_backend.core.token_version import CurrentUser
from telstar_backend.oauth import link_service
from telstar_backend.oauth.service import OAuthLoginError
from telstar_backend.oauth.twitch import (
    TwitchAuthError,
    TwitchOAuthClientDep,
    TwitchOAuthError,
)
from telstar_backend.oauth.twitch_tokens import get_twitch_access

SOCIAL_PREFIX = "/api/v1/social"
router = APIRouter(prefix=f"{SOCIAL_PREFIX}/twitch", tags=["social"])

CALLBACK_PATH = f"{SOCIAL_PREFIX}/twitch/callback"
LINK_STATE_COOKIE_NAME = "oauth_link_state"


class LinkStartData(BaseModel):
    authorize_url: str


def _cookie_samesite() -> str:
    return "none" if settings.COOKIE_SAMESITE == "none" else "lax"


def _frontend_redirect(**params: str) -> RedirectResponse:
    fragment = urlencode({"provider": "twitch", **params})
    response = RedirectResponse(
        url=f"{settings.FRONTEND_SOCIAL_REDIRECT_URL}#{fragment}",
        status_code=303,
    )
    response.delete_cookie(
        key=LINK_STATE_COOKIE_NAME,
        path=CALLBACK_PATH,
        secure=settings.is_cookie_secure,
        httponly=True,
        samesite=_cookie_samesite(),
    )
    return response


@router.post("/link", response_model=SuccessResponse[LinkStartData])
async def start_twitch_link(
    user: CurrentUser,
    response: Response,
    redis: RedisClient,
) -> SuccessResponse[LinkStartData]:
    try:
        authorize_url, browser_nonce = await link_service.start_twitch_link(user=user, redis=redis)
    except OAuthLoginError as exc:
        raise AppError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code=exc.reason,
            message="Twitch linking is not available right now.",
        ) from exc
    response.set_cookie(
        key=LINK_STATE_COOKIE_NAME,
        value=browser_nonce,
        max_age=settings.OAUTH_STATE_TTL_SECONDS,
        path=CALLBACK_PATH,
        secure=settings.is_cookie_secure,
        httponly=True,
        samesite=_cookie_samesite(),
    )
    return success_response(
        message="Redirect the user to authorize_url.",
        data=LinkStartData(authorize_url=authorize_url),
    )


@router.get("/callback", include_in_schema=False)
async def twitch_link_callback(
    request: Request,
    db: DbSession,
    redis: RedisClient,
    client: TwitchOAuthClientDep,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    try:
        await link_service.complete_twitch_link(
            state=state,
            browser_nonce=request.cookies.get(LINK_STATE_COOKIE_NAME),
            code=code,
            error=error,
            db=db,
            redis=redis,
            client=client,
        )
    except OAuthLoginError as exc:
        return _frontend_redirect(error=exc.reason)
    return _frontend_redirect(status="linked")

class TwitchChannelData(BaseModel):
    broadcaster_login: str
    title: str
    game_name: str
    broadcaster_language: str


@router.get("/channel", response_model=SuccessResponse[TwitchChannelData])
async def get_twitch_channel(
    user: CurrentUser,
    db: DbSession,
    redis: RedisClient,
    client: TwitchOAuthClientDep,
) -> SuccessResponse[TwitchChannelData]:
    access = await get_twitch_access(user_id=user.id, db=db, redis=redis, client=client)
    try:
        try:
            channel = await client.get_channel(access.access_token, access.broadcaster_id)
        except TwitchAuthError:
            access = await get_twitch_access(
                user_id=user.id, db=db, redis=redis, client=client, force_refresh=True
            )
            channel = await client.get_channel(access.access_token, access.broadcaster_id)
    except TwitchOAuthError as exc:
        raise AppError(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="TWITCH_UNAVAILABLE",
            message="Twitch is not responding. Try again shortly.",
        ) from exc
    return success_response(
        message="Twitch channel.",
        data=TwitchChannelData(
            broadcaster_login=channel.get("broadcaster_login", ""),
            title=channel.get("title", ""),
            game_name=channel.get("game_name", ""),
            broadcaster_language=channel.get("broadcaster_language", ""),
        ),
    )
