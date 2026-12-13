from urllib.parse import urlencode

from fastapi import APIRouter, Request, Response
from fastapi.responses import RedirectResponse

from telstar_backend.core.config import settings
from telstar_backend.core.database import DbSession
from telstar_backend.core.redis import RedisClient
from telstar_backend.core.responses import SuccessResponse, success_response
from telstar_backend.oauth import google_service
from telstar_backend.oauth.google import GoogleOAuthClientDep
from telstar_backend.oauth.schemas import OAuthExchangeRequest, OAuthLoginData
from telstar_backend.oauth.service import OAuthLoginError, exchange_login_code

router = APIRouter(prefix=f"{settings.AUTH_PREFIX}/google", tags=["oauth"])

CALLBACK_PATH = f"{settings.AUTH_PREFIX}/google/callback"


def _state_cookie_samesite() -> str:
    return "none" if settings.COOKIE_SAMESITE == "none" else "lax"


def _frontend_redirect(**params: str) -> RedirectResponse:
    fragment = urlencode({"provider": "google", **params})
    response = RedirectResponse(
        url=f"{settings.FRONTEND_OAUTH_CALLBACK_URL}#{fragment}",
        status_code=303,
    )
    response.delete_cookie(
        key=settings.OAUTH_STATE_COOKIE_NAME,
        path=CALLBACK_PATH,
        domain=None,
        secure=settings.is_cookie_secure,
        httponly=True,
        samesite=_state_cookie_samesite(),
    )
    return response


@router.get("/login")
async def google_login(redis: RedisClient) -> RedirectResponse:
    try:
        authorize_url, browser_nonce = await google_service.start_google_login(redis=redis)
    except OAuthLoginError as exc:
        return _frontend_redirect(error=exc.reason)
    response = RedirectResponse(url=authorize_url, status_code=302)
    response.set_cookie(
        key=settings.OAUTH_STATE_COOKIE_NAME,
        value=browser_nonce,
        max_age=settings.OAUTH_STATE_TTL_SECONDS,
        path=CALLBACK_PATH,
        domain=None,
        secure=settings.is_cookie_secure,
        httponly=True,
        samesite=_state_cookie_samesite(),
    )
    return response


@router.get("/callback", include_in_schema=False)
async def google_callback(
    request: Request,
    db: DbSession,
    redis: RedisClient,
    client: GoogleOAuthClientDep,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    try:
        login_code = await google_service.complete_google_login(
            state=state,
            browser_nonce=request.cookies.get(settings.OAUTH_STATE_COOKIE_NAME),
            code=code,
            error=error,
            db=db,
            redis=redis,
            client=client,
        )
    except OAuthLoginError as exc:
        return _frontend_redirect(error=exc.reason)
    return _frontend_redirect(code=login_code)


@router.post(
    "/exchange",
    response_model=SuccessResponse[OAuthLoginData],
)
async def exchange_google_login_code(
    payload: OAuthExchangeRequest,
    response: Response,
    db: DbSession,
    redis: RedisClient,
) -> SuccessResponse[OAuthLoginData]:
    data = await exchange_login_code(
        code=payload.code,
        db=db,
        redis=redis,
        response=response,
    )
    return success_response(message="Login successful.", data=data)
