import asyncio
import json
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError
from test_auth import AuthFakeDb, AuthFakeRedis, RecordingEmailService, _FakeResult

from telstar_backend.core.config import settings
from telstar_backend.core.database import get_db
from telstar_backend.core.email import get_email_service
from telstar_backend.core.redis import get_redis
from telstar_backend.core.security import hash_password
from telstar_backend.main import app
from telstar_backend.oauth.twitch import (
    TwitchAuthError,
    TwitchIdentity,
    TwitchOAuthClient,
    TwitchOAuthError,
    build_authorize_url,
    get_twitch_oauth_client,
)
from telstar_backend.users.models import OAuthAccount, User

BASE = "/api/v1/auth/twitch"
FRONTEND_CALLBACK = "https://telstar.live/auth/callback"


class OAuthFakeDb(AuthFakeDb):
    """AuthFakeDb that also stores OAuthAccount rows."""

    def __init__(self) -> None:
        super().__init__()
        self.accounts: dict[uuid.UUID, OAuthAccount] = {}
        self._pending_accounts: list[OAuthAccount] = []

    def add(self, obj: Any) -> None:
        if isinstance(obj, OAuthAccount):
            if obj.id is None:
                obj.id = uuid.uuid4()
            self._pending_accounts.append(obj)
            return
        super().add(obj)

    async def commit(self) -> None:
        pending = list(self._pending_accounts)
        self._pending_accounts.clear()
        for account in pending:
            for other in self.accounts.values():
                if other.provider == account.provider and (
                    other.provider_user_id == account.provider_user_id
                    or other.user_id == account.user_id
                ):
                    raise IntegrityError("duplicate oauth account", {}, Exception())
            if account.user_id not in self.users and not any(
                u.id == account.user_id for u in self._pending
            ):
                raise IntegrityError("oauth_accounts.user_id foreign key", {}, Exception())
            self.accounts[account.id] = account
        await super().commit()

    async def flush(self) -> None:
        for user in self._pending:
            self.users[user.id] = user
        self._pending.clear()

    async def rollback(self) -> None:
        self._pending_accounts.clear()
        await super().rollback()

    async def execute(self, stmt: Any) -> _FakeResult:
        entity = stmt.column_descriptions[0].get("entity") if stmt.is_select else None
        if entity is OAuthAccount:
            params = stmt.compile().params
            rows = [
                a
                for a in self.accounts.values()
                if ("provider_1" not in params or a.provider == params["provider_1"])
                and (
                    "provider_user_id_1" not in params
                    or a.provider_user_id == params["provider_user_id_1"]
                )
                and ("user_id_1" not in params or a.user_id == params["user_id_1"])
            ]
            if [c.key for c in stmt.selected_columns] == ["id"]:
                return _FakeResult([a.id for a in rows])
            return _FakeResult(rows)
        return await super().execute(stmt)


class FakeTwitchOAuthClient:
    """In-memory stand-in for TwitchOAuthClient."""

    def __init__(self) -> None:
        self.identity = TwitchIdentity(
            id="1001",
            login="ShabdLive",
            email="streamer@example.com",
            email_verified=True,
            avatar_url=None,
        )
        self.exchanged: list[str] = []
        self.revoked: list[str] = []
        self.identity_error: Exception | None = None

    async def exchange_code(self, code: str) -> str:
        self.exchanged.append(code)
        if code == "bad":
            raise TwitchAuthError("Invalid authorization code", 400)
        if code == "down":
            raise TwitchOAuthError("Twitch is down", 503)
        return f"access-{len(self.exchanged)}"

    async def get_identity(self, _access_token: str) -> TwitchIdentity:
        if self.identity_error is not None:
            raise self.identity_error
        return self.identity

    async def revoke(self, access_token: str) -> None:
        self.revoked.append(access_token)


@pytest.fixture
def twitch_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "ENVIRONMENT", "local")
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://telstar.live"])
    monkeypatch.setattr(settings, "TWITCH_CLIENT_ID", "client-123")
    monkeypatch.setattr(settings, "TWITCH_CLIENT_SECRET", "secret-456")
    monkeypatch.setattr(settings, "FRONTEND_OAUTH_CALLBACK_URL", FRONTEND_CALLBACK)


@pytest.fixture
def twitch_env(twitch_settings: None) -> Any:
    db = OAuthFakeDb()
    redis = AuthFakeRedis()
    fake = FakeTwitchOAuthClient()

    async def override_db() -> Any:
        yield db

    async def override_redis() -> Any:
        return redis

    async def override_mailer() -> Any:
        return RecordingEmailService()

    async def override_twitch() -> Any:
        return fake

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[get_email_service] = override_mailer
    app.dependency_overrides[get_twitch_oauth_client] = override_twitch
    client = TestClient(app)
    try:
        yield client, db, redis, fake
    finally:
        app.dependency_overrides.clear()


def _start_login(client: TestClient) -> str:
    resp = client.get(f"{BASE}/login", follow_redirects=False)
    assert resp.status_code == 302
    query = parse_qs(urlsplit(resp.headers["location"]).query)
    return query["state"][0]


def _callback(client: TestClient, **params: str) -> dict[str, list[str]]:
    resp = client.get(f"{BASE}/callback", params=params, follow_redirects=False)
    assert resp.status_code == 303
    location = resp.headers["location"]
    assert location.startswith(f"{FRONTEND_CALLBACK}#")
    assert "?" not in location
    return parse_qs(urlsplit(location).fragment)


def _login_with_twitch(client: TestClient) -> dict[str, list[str]]:
    state = _start_login(client)
    return _callback(client, code="good-code", state=state)


def _create_user(
    db: OAuthFakeDb,
    email: str,
    *,
    verified: bool = True,
    active: bool = True,
    username: str | None = None,
) -> User:
    user = User(
        id=uuid.uuid4(),
        email=email,
        username=username,
        hashed_password=hash_password("StrongPassword123!"),
        is_active=active,
        is_verified=verified,
        token_version=0,
        created_at=datetime.now(UTC),
    )
    db.users[user.id] = user
    return user


def test_login_with_twitch_creates_user_and_exchanges_code(twitch_env: Any) -> None:
    client, db, _redis, fake = twitch_env

    start = client.get(f"{BASE}/login", follow_redirects=False)
    assert start.status_code == 302
    location = start.headers["location"]
    assert location.startswith("https://id.twitch.tv/oauth2/authorize?")
    query = parse_qs(urlsplit(location).query)
    assert query["client_id"] == ["client-123"]
    assert query["redirect_uri"] == [settings.TWITCH_REDIRECT_URI]
    assert query["response_type"] == ["code"]
    assert query["scope"] == ["openid user:read:email"]
    claims = json.loads(query["claims"][0])
    assert {"email", "email_verified"} <= set(claims["userinfo"])
    state_cookie = next(
        c for c in start.headers.get_list("set-cookie") if c.startswith("oauth_state=")
    )
    assert "HttpOnly" in state_cookie
    assert f"Path={BASE}/callback" in state_cookie

    result = _callback(client, code="good-code", state=query["state"][0])
    assert result["provider"] == ["twitch"]
    login_code = result["code"][0]
    assert fake.revoked == ["access-1"]

    (user,) = db.users.values()
    assert user.email == "streamer@example.com"
    assert user.is_verified is True
    assert user.username is None
    (account,) = db.accounts.values()
    assert account.user_id == user.id
    assert account.provider == "twitch"
    assert account.provider_user_id == "1001"
    assert account.provider_login == "ShabdLive"

    exchange = client.post(f"{BASE}/exchange", json={"code": login_code})
    assert exchange.status_code == 200
    data = exchange.json()["data"]
    assert data["access"]
    assert data["csrf_token"]
    assert data["username_required"] is True
    assert any(
        c.startswith("refresh_token=") and "HttpOnly" in c
        for c in exchange.headers.get_list("set-cookie")
    )

    reused = client.post(f"{BASE}/exchange", json={"code": login_code})
    assert reused.status_code == 400
    assert reused.json()["error"]["code"] == "INVALID_LOGIN_CODE"

    set_name = client.post(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {data['access']}"},
        json={"username": "shabd_live"},
    )
    assert set_name.status_code == 200

    second = _login_with_twitch(client)
    assert len(db.users) == 1
    assert len(db.accounts) == 1
    again = client.post(f"{BASE}/exchange", json={"code": second["code"][0]})
    assert again.json()["data"]["username_required"] is False


def test_twitch_login_links_existing_verified_account(twitch_env: Any) -> None:
    client, db, _redis, _fake = twitch_env
    user = _create_user(db, "streamer@example.com", username="streamer_01")

    result = _login_with_twitch(client)
    assert "code" in result
    assert len(db.users) == 1
    (account,) = db.accounts.values()
    assert account.user_id == user.id

    password_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "streamer_01", "password": "StrongPassword123!"},
    )
    assert password_login.status_code == 200


def test_twitch_login_takes_over_unverified_account_safely(twitch_env: Any) -> None:
    client, db, _redis, _fake = twitch_env
    user = _create_user(db, "streamer@example.com", verified=False)

    result = _login_with_twitch(client)
    assert "code" in result
    assert user.is_verified is True

    old_password = client.post(
        "/api/v1/auth/login",
        json={"identifier": "streamer@example.com", "password": "StrongPassword123!"},
    )
    assert old_password.status_code == 401


def test_twitch_login_requires_verified_email(twitch_env: Any) -> None:
    client, db, _redis, fake = twitch_env
    fake.identity = TwitchIdentity(
        id="2002",
        login="NoEmail",
        email=None,
        email_verified=False,
        avatar_url=None,
    )

    result = _login_with_twitch(client)
    assert result["error"] == ["email_not_verified"]
    assert db.users == {}
    assert db.accounts == {}


def test_twitch_login_rejects_second_twitch_account_and_disabled_users(twitch_env: Any) -> None:
    client, db, _redis, fake = twitch_env
    user = _create_user(db, "streamer@example.com")
    assert "code" in _login_with_twitch(client)

    fake.identity = TwitchIdentity(
        id="3003",
        login="OtherChannel",
        email="streamer@example.com",
        email_verified=True,
        avatar_url=None,
    )
    other = _login_with_twitch(client)
    assert other["error"] == ["different_twitch_account"]
    assert len(db.accounts) == 1

    fake.identity = TwitchIdentity(
        id="1001",
        login="ShabdLive",
        email="streamer@example.com",
        email_verified=True,
        avatar_url=None,
    )
    user.is_active = False
    disabled = _login_with_twitch(client)
    assert disabled["error"] == ["account_disabled"]


def test_twitch_callback_state_and_error_handling(twitch_env: Any) -> None:
    client, db, _redis, fake = twitch_env

    state = _start_login(client)
    client.cookies.clear()
    assert _callback(client, code="good-code", state=state)["error"] == ["invalid_state"]
    assert _callback(client, code="good-code", state=state)["error"] == ["expired_state"]
    assert _callback(client, code="good-code")["error"] == ["invalid_state"]

    state = _start_login(client)
    denied = _callback(client, error="access_denied", state=state)
    assert denied["error"] == ["access_denied"]

    state = _start_login(client)
    assert _callback(client, code="bad", state=state)["error"] == ["exchange_failed"]

    state = _start_login(client)
    assert _callback(client, code="down", state=state)["error"] == ["twitch_unavailable"]

    fake.identity_error = TwitchOAuthError("userinfo failed", 500)
    state = _start_login(client)
    assert _callback(client, code="good-code", state=state)["error"] == ["twitch_unavailable"]
    assert fake.revoked == ["access-3"]

    assert db.users == {}

    bad_exchange = client.post(f"{BASE}/exchange", json={"code": "x" * 32})
    assert bad_exchange.status_code == 400
    assert bad_exchange.json()["error"]["code"] == "INVALID_LOGIN_CODE"


def test_twitch_login_not_configured_redirects_with_error(
    twitch_env: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, _db, _redis, _fake = twitch_env
    monkeypatch.setattr(settings, "TWITCH_CLIENT_SECRET", "")

    resp = client.get(f"{BASE}/login", follow_redirects=False)
    assert resp.status_code == 303
    fragment = parse_qs(urlsplit(resp.headers["location"]).fragment)
    assert fragment["error"] == ["not_configured"]


def test_twitch_oauth_client_maps_http_responses(twitch_settings: None) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/oauth2/token":
            form = parse_qs(request.content.decode())
            if form.get("code") == ["bad"]:
                return httpx.Response(400, json={"status": 400, "message": "Invalid code"})
            return httpx.Response(
                200,
                json={"access_token": "a1", "id_token": "jwt", "token_type": "bearer"},
            )
        if request.url.path == "/oauth2/userinfo":
            if request.headers["authorization"] == "Bearer dead":
                return httpx.Response(401, json={"status": 401})
            return httpx.Response(
                200,
                json={
                    "sub": "1001",
                    "preferred_username": "ShabdLive",
                    "email": "streamer@example.com",
                    "email_verified": True,
                    "picture": "https://static-cdn.jtvnw.net/a.png",
                },
            )
        if request.url.path == "/oauth2/revoke":
            return httpx.Response(400, json={"status": 400, "message": "Invalid token"})
        return httpx.Response(503)

    async def run() -> None:
        client = TwitchOAuthClient(httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        assert await client.exchange_code("good") == "a1"
        with pytest.raises(TwitchAuthError):
            await client.exchange_code("bad")
        identity = await client.get_identity("a1")
        assert identity == TwitchIdentity(
            id="1001",
            login="ShabdLive",
            email="streamer@example.com",
            email_verified=True,
            avatar_url="https://static-cdn.jtvnw.net/a.png",
        )
        with pytest.raises(TwitchAuthError):
            await client.get_identity("dead")
        await client.revoke("dead")
        await client.aclose()

    asyncio.run(run())

    token_form = parse_qs(seen[0].content.decode())
    assert token_form["grant_type"] == ["authorization_code"]
    assert token_form["client_id"] == ["client-123"]
    assert token_form["client_secret"] == ["secret-456"]
    assert token_form["redirect_uri"] == [settings.TWITCH_REDIRECT_URI]

    url = build_authorize_url("state-xyz")
    query = parse_qs(urlsplit(url).query)
    assert query["state"] == ["state-xyz"]
    assert query["scope"] == ["openid user:read:email"]
