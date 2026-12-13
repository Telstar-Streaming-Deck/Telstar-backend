import asyncio
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from test_auth import AuthFakeRedis, RecordingEmailService
from test_oauth_twitch import OAuthFakeDb, _create_user

from telstar_backend.core.config import settings
from telstar_backend.core.database import get_db
from telstar_backend.core.email import get_email_service
from telstar_backend.core.redis import get_redis
from telstar_backend.main import app
from telstar_backend.oauth.google import (
    GoogleAuthError,
    GoogleIdentity,
    GoogleOAuthClient,
    GoogleOAuthError,
    get_google_oauth_client,
)

BASE = "/api/v1/auth/google"
FRONTEND_CALLBACK = "https://telstar.live/auth/callback"


class FakeGoogleOAuthClient:
    """In-memory stand-in for GoogleOAuthClient."""

    def __init__(self) -> None:
        self.identity = GoogleIdentity(
            id="109876543210987654321",
            login="Sush Live",
            email="streamer@gmail.com",
            email_verified=True,
            avatar_url=None,
        )
        self.revoked: list[str] = []

    async def exchange_code(self, code: str) -> str:
        if code == "bad":
            raise GoogleAuthError("Invalid authorization code", 400)
        if code == "down":
            raise GoogleOAuthError("Google is down", 503)
        return "google-access"

    async def get_identity(self, _access_token: str) -> GoogleIdentity:
        return self.identity

    async def revoke(self, access_token: str) -> None:
        self.revoked.append(access_token)


@pytest.fixture
def google_env(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(settings, "ENVIRONMENT", "local")
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://telstar.live"])
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "gclient-123")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "gsecret-456")
    monkeypatch.setattr(settings, "FRONTEND_OAUTH_CALLBACK_URL", FRONTEND_CALLBACK)
    db = OAuthFakeDb()
    redis = AuthFakeRedis()
    fake = FakeGoogleOAuthClient()

    async def override_db() -> Any:
        yield db

    async def override_redis() -> Any:
        return redis

    async def override_mailer() -> Any:
        return RecordingEmailService()

    async def override_google() -> Any:
        return fake

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[get_email_service] = override_mailer
    app.dependency_overrides[get_google_oauth_client] = override_google
    try:
        yield TestClient(app), db, fake
    finally:
        app.dependency_overrides.clear()


def _login(client: TestClient, code: str = "good-code") -> dict[str, list[str]]:
    start = client.get(f"{BASE}/login", follow_redirects=False)
    assert start.status_code == 302
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    resp = client.get(
        f"{BASE}/callback", params={"code": code, "state": state}, follow_redirects=False
    )
    assert resp.status_code == 303
    return parse_qs(urlsplit(resp.headers["location"]).fragment)


def test_login_with_google_creates_user_and_exchanges_code(google_env: Any) -> None:
    client, db, fake = google_env

    start = client.get(f"{BASE}/login", follow_redirects=False)
    location = start.headers["location"]
    assert location.startswith("https://accounts.google.com/o/oauth2/v2/auth?")
    query = parse_qs(urlsplit(location).query)
    assert query["client_id"] == ["gclient-123"]
    assert query["redirect_uri"] == [settings.GOOGLE_REDIRECT_URI]
    assert query["scope"] == ["openid email profile"]
    assert any(
        c.startswith("oauth_state=") and f"Path={BASE}/callback" in c
        for c in start.headers.get_list("set-cookie")
    )

    result = _login(client)
    assert result["provider"] == ["google"]
    assert fake.revoked == ["google-access"]
    (user,) = db.users.values()
    assert user.email == "streamer@gmail.com"
    (account,) = db.accounts.values()
    assert account.provider == "google"
    assert account.provider_user_id == "109876543210987654321"

    exchange = client.post(f"{BASE}/exchange", json={"code": result["code"][0]})
    assert exchange.status_code == 200
    assert exchange.json()["data"]["access"]


def test_google_login_links_existing_email_user(google_env: Any) -> None:
    client, db, _fake = google_env
    existing = _create_user(db, "streamer@gmail.com", username="shabd")

    result = _login(client)
    assert "code" in result
    (account,) = db.accounts.values()
    assert account.user_id == existing.id


def test_google_state_cannot_be_used_on_twitch_callback(google_env: Any) -> None:
    client, _db, _fake = google_env
    start = client.get(f"{BASE}/login", follow_redirects=False)
    state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
    resp = client.get(
        "/api/v1/auth/twitch/callback",
        params={"code": "x", "state": state},
        follow_redirects=False,
    )
    assert parse_qs(urlsplit(resp.headers["location"]).fragment)["error"] == ["expired_state"]


def test_google_errors_map_to_reasons(google_env: Any) -> None:
    client, _db, _fake = google_env
    assert _login(client, code="bad")["error"] == ["exchange_failed"]
    assert _login(client, code="down")["error"] == ["google_unavailable"]


def test_google_not_configured(google_env: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _db, _fake = google_env
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "")
    resp = client.get(f"{BASE}/login", follow_redirects=False)
    assert resp.status_code == 303
    assert "error=not_configured" in resp.headers["location"]


def test_google_client_parses_userinfo() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(200, json={"access_token": "tok"})
        if request.url.path == "/v1/userinfo":
            assert request.headers["authorization"] == "Bearer tok"
            return httpx.Response(
                200,
                json={"sub": "42", "email": "a@gmail.com", "email_verified": True, "name": "A"},
            )
        return httpx.Response(200)

    async def run() -> GoogleIdentity:
        client = GoogleOAuthClient(httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        token = await client.exchange_code("code")
        identity = await client.get_identity(token)
        await client.revoke(token)
        await client.aclose()
        return identity

    identity = asyncio.run(run())
    assert identity == GoogleIdentity("42", "A", "a@gmail.com", True, None)
