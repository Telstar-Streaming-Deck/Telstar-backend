from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
from fastapi import Depends

from telstar_backend.core.config import settings

GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_LOGIN_SCOPES = ("openid", "email", "profile")


class GoogleOAuthError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GoogleAuthError(GoogleOAuthError):
    """Raised when Google rejects an authorization code or access token."""


@dataclass(frozen=True)
class GoogleIdentity:

    id: str
    login: str | None
    email: str | None
    email_verified: bool
    avatar_url: str | None


def build_authorize_url(state: str) -> str:
    query = urlencode(
        {
            "client_id": settings.GOOGLE_CLIENT_ID,
            "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": " ".join(GOOGLE_LOGIN_SCOPES),
            "state": state,
            "access_type": "online",
            "prompt": "select_account",
        }
    )
    return f"{GOOGLE_AUTHORIZE_URL}?{query}"


class GoogleOAuthClient:

    def __init__(self, http: httpx.AsyncClient | None = None) -> None:
        self._http = http

    @property
    def http(self) -> httpx.AsyncClient:
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=settings.GOOGLE_HTTP_TIMEOUT_SECONDS)
        return self._http

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            return await self.http.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise GoogleOAuthError(f"Could not reach Google: {exc.__class__.__name__}.") from exc

    async def exchange_code(self, code: str) -> str:
        response = await self._request(
            "POST",
            GOOGLE_TOKEN_URL,
            data={
                "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            },
        )
        if response.status_code in {400, 401, 403}:
            raise GoogleAuthError("Google rejected the authorization code.", response.status_code)
        if response.status_code != 200:
            raise GoogleOAuthError("Google token endpoint failed.", response.status_code)
        access_token = response.json().get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise GoogleOAuthError("Google token response did not include an access token.")
        return access_token

    async def get_identity(self, access_token: str) -> GoogleIdentity:
        response = await self._request(
            "GET",
            GOOGLE_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if response.status_code == 401:
            raise GoogleAuthError("Google access token is invalid.", 401)
        if response.status_code != 200:
            raise GoogleOAuthError("Google userinfo request failed.", response.status_code)
        body = response.json()
        user_id = body.get("sub")
        if not user_id:
            raise GoogleOAuthError("Google userinfo response did not include a user id.")
        name = body.get("name") or None
        return GoogleIdentity(
            id=str(user_id),
            login=name[:64] if name else None,  # provider_login is String(64)
            email=body.get("email") or None,
            email_verified=body.get("email_verified") is True,
            avatar_url=body.get("picture") or None,
        )

    async def revoke(self, access_token: str) -> None:
        response = await self._request("POST", GOOGLE_REVOKE_URL, data={"token": access_token})
        if response.status_code not in {200, 400}:
            raise GoogleOAuthError("Google token revocation failed.", response.status_code)


google_oauth_client = GoogleOAuthClient()


async def get_google_oauth_client() -> GoogleOAuthClient:
    return google_oauth_client


GoogleOAuthClientDep = Annotated[GoogleOAuthClient, Depends(get_google_oauth_client)]
