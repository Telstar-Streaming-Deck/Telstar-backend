import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from telstar_backend.core.config import settings
from telstar_backend.core.csrf import (
    VerifiedRefreshPayload,
    clear_auth_cookies,
    generate_csrf_token,
    set_auth_cookies,
)
from telstar_backend.core.database import get_db
from telstar_backend.core.redis import get_redis
from telstar_backend.core.security import create_refresh_token


class _StubRedis:
    def __init__(self, store: dict[str, str] | None = None) -> None:
        self.store = store or {}

    async def mget(self, *keys: str) -> list[str | None]:
        return [self.store.get(key) for key in keys]

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = str(value)
        return True


class _StubResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def one_or_none(self) -> Any:
        return self._value


class _StubDb:
    def __init__(self, token_version: int = 0, is_active: bool = True) -> None:
        self.token_version = token_version
        self.is_active = is_active

    async def execute(self, _stmt: Any) -> _StubResult:
        return _StubResult(
            SimpleNamespace(
                token_version=self.token_version,
                is_active=self.is_active,
            )
        )


def _build_test_app(db: _StubDb, redis: _StubRedis) -> FastAPI:
    app = FastAPI()

    @app.post("/api/v1/auth/issue")
    async def issue(response: Response, user_id: str, tv: int = 0) -> dict[str, str]:
        refresh_token, refresh_jti = create_refresh_token(user_id, token_version=tv)
        csrf_token = set_auth_cookies(response, refresh_token, refresh_jti)
        return {"csrf_token": csrf_token}

    @app.post("/api/v1/auth/refresh")
    async def refresh(payload: VerifiedRefreshPayload) -> dict[str, Any]:
        return {"sub": payload["sub"], "tv": payload["tv"], "jti": payload["jti"]}

    @app.post("/api/v1/auth/logout")
    async def logout(response: Response, _payload: VerifiedRefreshPayload) -> dict[str, bool]:
        clear_auth_cookies(response)
        return {"logged_out": True}

    async def override_db() -> Any:
        yield db

    async def override_redis() -> Any:
        return redis

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = override_redis
    return app


def test_cookie_attributes_local_vs_production(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id = str(uuid.uuid4())
    app = _build_test_app(_StubDb(), _StubRedis())

    # Local defaults: Secure=False, Domain=None, refresh Path=/api/v1/auth, csrf Path=/
    monkeypatch.setattr(settings, "ENVIRONMENT", "local")
    with TestClient(app) as client:
        resp = client.post(f"/api/v1/auth/issue?user_id={user_id}")
        assert resp.status_code == 200
        set_cookies = resp.headers.get_list("set-cookie")
        refresh_header = next(c for c in set_cookies if c.startswith("refresh_token="))
        csrf_header = next(c for c in set_cookies if c.startswith("csrf_token="))

        assert "HttpOnly" in refresh_header
        assert "Path=/api/v1/auth" in refresh_header
        assert "SameSite=lax" in refresh_header
        assert "Secure" not in refresh_header
        assert "Domain=" not in refresh_header

        assert "HttpOnly" not in csrf_header
        assert "Path=/" in csrf_header
        assert "SameSite=lax" in csrf_header
        assert "Secure" not in csrf_header
        assert "Domain=" not in csrf_header

    # Production config: Secure=True, csrf_token scoped to .example.com, refresh_token host-only
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "CSRF_COOKIE_DOMAIN", ".example.com")
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])

    with TestClient(app, base_url="https://api.example.com") as client:
        resp = client.post(f"/api/v1/auth/issue?user_id={user_id}")
        set_cookies = resp.headers.get_list("set-cookie")
        refresh_header = next(c for c in set_cookies if c.startswith("refresh_token="))
        csrf_header = next(c for c in set_cookies if c.startswith("csrf_token="))

        assert "Secure" in refresh_header
        assert "HttpOnly" in refresh_header
        assert "Path=/api/v1/auth" in refresh_header
        assert "Domain=" not in refresh_header

        assert "Secure" in csrf_header
        assert "HttpOnly" not in csrf_header
        assert "Path=/" in csrf_header
        assert "Domain=.example.com" in csrf_header

        csrf_val = resp.json()["csrf_token"]
        logout_resp = client.post(
            "/api/v1/auth/logout",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": csrf_val,
            },
        )
        assert logout_resp.status_code == 200
        clear_cookies = logout_resp.headers.get_list("set-cookie")
        clear_refresh = next(c for c in clear_cookies if c.startswith("refresh_token="))
        clear_csrf = next(c for c in clear_cookies if c.startswith("csrf_token="))
        assert "Path=/api/v1/auth" in clear_refresh
        assert "Max-Age=0" in clear_refresh
        assert "Path=/" in clear_csrf
        assert "Domain=.example.com" in clear_csrf
        assert "Max-Age=0" in clear_csrf


def test_refresh_succeeds_with_allowed_origin_referer_and_jti_csrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])
    user_id = str(uuid.uuid4())
    refresh_token, refresh_jti = create_refresh_token(user_id, token_version=0)
    csrf_token = generate_csrf_token(refresh_jti)

    app = _build_test_app(
        _StubDb(token_version=0),
        _StubRedis({f"auth:tv:{user_id}": "0"}),
    )

    with TestClient(app) as client:
        client.cookies.set("refresh_token", refresh_token)
        client.cookies.set("csrf_token", csrf_token)

        # Allowed Origin (example.com)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 200
        assert resp.json()["sub"] == user_id

        # Allowed Referer fallback when Origin is absent
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Referer": "https://example.com/settings",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 200

        # Same-origin (e.g., Swagger UI on the API host itself)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "http://testserver",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 200


def test_refresh_rejects_bad_or_missing_origin_and_referer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])
    user_id = str(uuid.uuid4())
    refresh_token, refresh_jti = create_refresh_token(user_id, token_version=0)
    csrf_token = generate_csrf_token(refresh_jti)

    app = _build_test_app(_StubDb(), _StubRedis({f"auth:tv:{user_id}": "0"}))

    with TestClient(app) as client:
        client.cookies.set("refresh_token", refresh_token)
        client.cookies.set("csrf_token", csrf_token)

        # Missing both Origin and Referer
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert resp.status_code == 403

        # Disallowed Origin
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://evil.com",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 403

        # Null Origin
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "null",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 403

        # Origin with path component
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com/evil",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 403

        # Disallowed Referer
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Referer": "https://evil.com/attack",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 403


def test_refresh_rejects_missing_mismatched_and_planted_csrf_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])
    user_id = str(uuid.uuid4())
    refresh_token, refresh_jti = create_refresh_token(user_id, token_version=0)
    real_csrf = generate_csrf_token(refresh_jti)

    app = _build_test_app(_StubDb(), _StubRedis({f"auth:tv:{user_id}": "0"}))

    with TestClient(app) as client:
        client.cookies.set("refresh_token", refresh_token)

        # Missing CSRF cookie & header
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://example.com"},
        )
        assert resp.status_code == 403

        # Cookie present, header missing
        client.cookies.set("csrf_token", real_csrf)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://example.com"},
        )
        assert resp.status_code == 403

        # Cookie != Header
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": "wrong-token",
            },
        )
        assert resp.status_code == 403

        # Subdomain cookie-planting attack: cookie == header, but not HMAC-bound to victim's refresh_jti
        planted = "attacker-planted-csrf-value"
        client.cookies.set("csrf_token", planted)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": planted,
            },
        )
        assert resp.status_code == 403
        assert resp.json()["detail"] == "CSRF token does not match session."


def test_refresh_checks_token_version_and_revocation_throttle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])
    monkeypatch.setattr(settings, "TOKEN_REVOCATION_WAIT_TIMEOUT_SECONDS", 0.02)

    user_id = str(uuid.uuid4())
    refresh_token, refresh_jti = create_refresh_token(user_id, token_version=0)
    csrf_token = generate_csrf_token(refresh_jti)
    redis = _StubRedis({f"auth:tv:{user_id}": "1"})
    app = _build_test_app(_StubDb(token_version=1), redis)

    with TestClient(app) as client:
        # Missing refresh cookie -> 401
        client.cookies.set("csrf_token", csrf_token)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 401

        # Revoked refresh token (tv=0 != cached 1) -> 401
        client.cookies.set("refresh_token", refresh_token)
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 401

        # Revocation in progress timeout -> 503 with Retry-After
        redis.store[f"auth:revoking:{user_id}"] = "1"
        resp = client.post(
            "/api/v1/auth/refresh",
            headers={
                "Origin": "https://example.com",
                "X-CSRF-Token": csrf_token,
            },
        )
        assert resp.status_code == 503
        assert resp.headers["Retry-After"] == "1"
