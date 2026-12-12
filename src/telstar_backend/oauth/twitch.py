import json
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
from fastapi import Depends

from telstar_backend.core.config import settings

TWITCH_AUTHORIZE_URL = "https://id.twitch.tv/oauth2/authorize"
TWITCH_TOKEN_URL = "https://id.twitch.tv/oauth2/token"
TWITCH_USERINFO_URL = "https://id.twitch.tv/oauth2/userinfo"
TWITCH_REVOKE_URL = "https://id.twitch.tv/oauth2/revoke"
TWITCH_LOGIN_SCOPES = ("openid", "user:read:email")
TWITCH_USERINFO_CLAIMS = {
    "userinfo": {
        "email": None,
        "email_verified": None,
        "preferred_username": None,
        "picture": None,
    }
}


class TwitchOAuthError(Exception):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class TwitchAuthError(TwitchOAuthError):
    """Raised when Twitch rejects an authorization code or access token."""


@dataclass(frozen=True)
class TwitchIdentity:
    """Twitch account details returned by the OIDC userinfo endpoint"""

    id: str
    login: str | None
    email: str | None
    email_verified: bool
    avatar_url: str | None


def build_authorize_url(state: str) -> str:
    """Build the Twitch consent page URL for Login with Twitch."""
    query = urlencode(
        {
            "client_id": settings.TWITCH_CLIENT_ID,
            "redirect_uri": settings.TWITCH_REDIRECT_URI,
            "response_type": "code",
            "scope": " ".join(TWITCH_LOGIN_SCOPES),
            "claims": json.dumps(TWITCH_USERINFO_CLAIMS, separators=(",", ":")),
            "state": state,
        }
    )
    return f"{TWITCH_AUTHORIZE_URL}?{query}"


class TwitchOAuthClient:
    """Thin async wrapper around the Twitch OAuth / OIDC endpoints used for login."""

    def __init__(self, http: httpx.AsyncClient | None = None) -> None:
        self._http = http

    @property
    def http(self) -> httpx.AsyncClient:
        """Return the underlying HTTP client, creating it on first use."""
        if self._http is None:
            self._http = httpx.AsyncClient(timeout=settings.TWITCH_HTTP_TIMEOUT_SECONDS)
        return self._http

    async def aclose(self) -> None:
        """Close the underlying HTTP client."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

    async def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        try:
            return await self.http.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise TwitchOAuthError(f"Could not reach Twitch: {exc.__class__.__name__}.") from exc

    async def exchange_code(self, code: str) -> str:
        """Exchange an authorization code for a Twitch access token."""
        response = await self._request(
            "POST",
            TWITCH_TOKEN_URL,
            data={
                "client_id": settings.TWITCH_CLIENT_ID,
                "client_secret": settings.TWITCH_CLIENT_SECRET,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": settings.TWITCH_REDIRECT_URI,
            },
        )
        if response.status_code in {400, 401, 403}:
            raise TwitchAuthError("Twitch rejected the authorization code.", response.status_code)
        if response.status_code != 200:
            raise TwitchOAuthError("Twitch token endpoint failed.", response.status_code)
        access_token = response.json().get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise TwitchOAuthError("Twitch token response did not include an access token.")
        return access_token

    async def get_identity(self, access_token: str) -> TwitchIdentity:
        """Fetch the Twitch user's id, email, and email verification status."""
        response = await self._request(
            "GET",
            TWITCH_USERINFO_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if response.status_code == 401:
            raise TwitchAuthError("Twitch access token is invalid.", 401)
        if response.status_code != 200:
            raise TwitchOAuthError("Twitch userinfo request failed.", response.status_code)
        body = response.json()
        user_id = body.get("sub")
        if not user_id:
            raise TwitchOAuthError("Twitch userinfo response did not include a user id.")
        return TwitchIdentity(
            id=str(user_id),
            login=body.get("preferred_username") or None,
            email=body.get("email") or None,
            email_verified=body.get("email_verified") is True,
            avatar_url=body.get("picture") or None,
        )

    async def revoke(self, access_token: str) -> None:
        """Revoke an access token. Already-invalid tokens are treated as revoked."""
        response = await self._request(
            "POST",
            TWITCH_REVOKE_URL,
            data={"client_id": settings.TWITCH_CLIENT_ID, "token": access_token},
        )
        if response.status_code not in {200, 400}:
            raise TwitchOAuthError("Twitch token revocation failed.", response.status_code)


twitch_oauth_client = TwitchOAuthClient()


async def get_twitch_oauth_client() -> TwitchOAuthClient:
    """Return the shared Twitch OAuth client."""
    return twitch_oauth_client


TwitchOAuthClientDep = Annotated[TwitchOAuthClient, Depends(get_twitch_oauth_client)]
