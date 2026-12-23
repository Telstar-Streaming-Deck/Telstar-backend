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
TWITCH_HELIX_URL = "https://api.twitch.tv/helix"
TWITCH_LOGIN_SCOPES = ("openid", "user:read:email")
TWITCH_LINK_SCOPES = ("openid", "channel:read:stream_key", "channel:manage:broadcast")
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

@dataclass(frozen=True)
class TwitchTokens:
    access_token: str
    refresh_token: str | None
    expires_in: int
    scopes: tuple[str, ...]


def build_authorize_url(
    state: str,
    *,
    scopes: tuple[str, ...] = TWITCH_LOGIN_SCOPES,
    redirect_uri: str | None = None,
    force_verify: bool = False,
) -> str:
    params = {
        "client_id": settings.TWITCH_CLIENT_ID,
        "redirect_uri": redirect_uri or settings.TWITCH_REDIRECT_URI,
        "response_type": "code",
        "scope": " ".join(scopes),
        "claims": json.dumps(TWITCH_USERINFO_CLAIMS, separators=(",", ":")),
        "state": state,
    }
    if force_verify:
        params["force_verify"] = "true"
    return f"{TWITCH_AUTHORIZE_URL}?{urlencode(params)}"

def _parse_tokens(body: dict[str, Any]) -> TwitchTokens:
    access_token = body.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise TwitchOAuthError("Twitch token response did not include an access token.")
    scope = body.get("scope") or ()
    return TwitchTokens(
        access_token=access_token,
        refresh_token=body.get("refresh_token") or None,
        expires_in=int(body.get("expires_in") or 0),
        scopes=tuple(scope) if isinstance(scope, list) else tuple(str(scope).split()),
    )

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

    async def exchange_code_for_tokens(self, code: str, *, redirect_uri: str) -> TwitchTokens:
        """Exchange an authorization code for access + refresh tokens."""
        response = await self._request(
            "POST",
            TWITCH_TOKEN_URL,
            data={
                "client_id": settings.TWITCH_CLIENT_ID,
                "client_secret": settings.TWITCH_CLIENT_SECRET,
                "code": code,
                "grant_type": "authorization_code",
                "redirect_uri": redirect_uri,
            },
        )
        if response.status_code in {400, 401, 403}:
            raise TwitchAuthError("Twitch rejected the authorization code.", response.status_code)
        if response.status_code != 200:
            raise TwitchOAuthError("Twitch token endpoint failed.", response.status_code)
        return _parse_tokens(response.json())

    async def refresh_tokens(self, refresh_token: str) -> TwitchTokens:
        """Use a refresh token to get a new access token (and usually a new refresh token)."""
        response = await self._request(
            "POST",
            TWITCH_TOKEN_URL,
            data={
                "client_id": settings.TWITCH_CLIENT_ID,
                "client_secret": settings.TWITCH_CLIENT_SECRET,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
        )
        if response.status_code in {400, 401}:
            raise TwitchAuthError("Twitch rejected the refresh token.", response.status_code)
        if response.status_code != 200:
            raise TwitchOAuthError("Twitch token refresh failed.", response.status_code)
        return _parse_tokens(response.json())

    async def get_channel(self, access_token: str, broadcaster_id: str) -> dict[str, Any]:
        """Fetch the user's channel info (title, category, language)."""
        response = await self._request(
            "GET",
            f"{TWITCH_HELIX_URL}/channels",
            params={"broadcaster_id": broadcaster_id},
            headers={
                "Authorization": f"Bearer {access_token}",
                "Client-Id": settings.TWITCH_CLIENT_ID,
            },
        )
        if response.status_code == 401:
            raise TwitchAuthError("Twitch access token is invalid.", 401)
        if response.status_code != 200:
            raise TwitchOAuthError("Twitch channel request failed.", response.status_code)
        data = response.json().get("data") or []
        if not data:
            raise TwitchOAuthError("Twitch channel not found.")
        return data[0]

    async def exchange_code(self, code: str) -> str:
        """Exchange a login authorization code for a Twitch access token."""
        tokens = await self.exchange_code_for_tokens(
            code, redirect_uri=settings.TWITCH_REDIRECT_URI
        )
        return tokens.access_token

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
