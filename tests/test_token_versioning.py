import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from redis.exceptions import RedisError

from telstar_backend.core.config import settings
from telstar_backend.core.database import get_db
from telstar_backend.core.redis import get_redis
from telstar_backend.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
)
from telstar_backend.core.token_version import (
    _ACQUIRE_REVOKING_SCRIPT,
    _COMMIT_REVOCATION_SCRIPT,
    _RELEASE_REVOKING_SCRIPT,
    TokenAuthError,
    TokenRevocationInProgressError,
    VerifiedAccessPayload,
    revoke_user_tokens,
    verify_token,
)


class FakeRedis:
    """In-memory async Redis double supporting mget, set(nx, ex), and the Lua scripts."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.mget_calls = 0
        self.set_calls: list[tuple[str, str, int | None, bool]] = []
        self.fail_reads = False

    async def mget(self, *keys: str) -> list[str | None]:
        self.mget_calls += 1
        if self.fail_reads:
            raise RedisError("Simulated Redis outage")
        return [self.store.get(key) for key in keys]

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        self.set_calls.append((key, value, ex, nx))
        if self.fail_reads:
            raise RedisError("Simulated Redis outage")
        if nx and key in self.store:
            return False
        self.store[key] = str(value)
        if ex is not None:
            self.ttls[key] = ex
        return True

    async def eval(self, script: str, _numkeys: int, *keys_and_args: Any) -> Any:
        if script == _ACQUIRE_REVOKING_SCRIPT:
            revoking_key, ttl = keys_and_args
            current = int(self.store.get(revoking_key, "0")) + 1
            self.store[revoking_key] = str(current)
            self.ttls[revoking_key] = int(ttl)
            return current

        if script == _COMMIT_REVOCATION_SCRIPT:
            tv_key, revoking_key, new_tv, ttl = keys_and_args
            new_tv_int = int(new_tv)
            current = self.store.get(tv_key)
            if current is None or new_tv_int > int(current):
                self.store[tv_key] = str(new_tv_int)
                self.ttls[tv_key] = int(ttl)
            remaining = int(self.store.get(revoking_key, "0")) - 1
            if remaining <= 0:
                self.store.pop(revoking_key, None)
                self.ttls.pop(revoking_key, None)
            else:
                self.store[revoking_key] = str(remaining)
            return remaining

        if script == _RELEASE_REVOKING_SCRIPT:
            (revoking_key,) = keys_and_args
            remaining = int(self.store.get(revoking_key, "0")) - 1
            if remaining <= 0:
                self.store.pop(revoking_key, None)
                self.ttls.pop(revoking_key, None)
            else:
                self.store[revoking_key] = str(remaining)
            return remaining

        raise AssertionError("Unexpected Lua script")


class _FakeExecuteResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def one_or_none(self) -> Any:
        return self._value

    def scalar_one_or_none(self) -> Any:
        return self._value


class FakeDbSession:
    """In-memory async SQLAlchemy session double for token_version tests."""

    def __init__(
        self,
        user_id: uuid.UUID,
        token_version: int = 0,
        is_active: bool = True,
    ) -> None:
        self.user_id = user_id
        self.token_version = token_version
        self.is_active = is_active
        self.select_calls = 0
        self.update_started = asyncio.Event()
        self.allow_update_finish: asyncio.Event | None = None
        self.raise_on_update: Exception | None = None
        self.committed = False
        self.rolled_back = False

    async def execute(self, stmt: Any) -> _FakeExecuteResult:
        if stmt.is_select:
            self.select_calls += 1
            return _FakeExecuteResult(
                SimpleNamespace(
                    token_version=self.token_version,
                    is_active=self.is_active,
                )
            )
        if stmt.is_update:
            self.update_started.set()
            if self.allow_update_finish is not None:
                await self.allow_update_finish.wait()
            if self.raise_on_update is not None:
                raise self.raise_on_update
            self.token_version += 1
            return _FakeExecuteResult(self.token_version)
        raise AssertionError(f"Unsupported statement: {stmt}")

    async def commit(self) -> None:
        self.committed = True

    async def rollback(self) -> None:
        self.rolled_back = True


def test_create_and_decode_tokens_with_tv() -> None:
    user_id = str(uuid.uuid4())
    access, _ = create_access_token(user_id, token_version=3)
    refresh, _ = create_refresh_token(user_id, token_version=3)

    access_payload = decode_token(access, expected_type="access")
    refresh_payload = decode_token(refresh, expected_type="refresh")

    assert access_payload["sub"] == user_id
    assert access_payload["tv"] == 3
    assert refresh_payload["tv"] == 3

    with pytest.raises(jwt.InvalidTokenError):
        decode_token(refresh, expected_type="access")


def test_decode_rejects_missing_or_invalid_tv() -> None:
    now = datetime.now(UTC)
    for bad_payload in [
        {"sub": str(uuid.uuid4()), "type": "access", "iat": now, "exp": now + timedelta(minutes=5)},
        {
            "sub": str(uuid.uuid4()),
            "type": "access",
            "tv": True,
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
        {
            "sub": str(uuid.uuid4()),
            "type": "access",
            "tv": -1,
            "iat": now,
            "exp": now + timedelta(minutes=5),
        },
    ]:
        raw = jwt.encode(bad_payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
        with pytest.raises(jwt.InvalidTokenError):
            decode_token(raw, expected_type="access")

    with pytest.raises(ValueError):
        create_access_token(str(uuid.uuid4()), token_version=-1)
    with pytest.raises(ValueError):
        create_access_token(str(uuid.uuid4()), token_version=True)


def test_verify_token_cache_hit_and_miss_with_7_day_ttl() -> None:
    async def scenario() -> None:
        user_id = uuid.uuid4()
        redis = FakeRedis()
        db = FakeDbSession(user_id=user_id, token_version=2, is_active=True)
        token, _ = create_access_token(str(user_id), token_version=2)

        # First call: cache miss -> DB hit -> cached with NX and 7-day TTL
        payload = await verify_token(token, "access", db, redis)  # type: ignore[arg-type]
        assert payload["tv"] == 2
        assert db.select_calls == 1
        assert redis.set_calls == [
            (f"auth:tv:{user_id}", "2", settings.TOKEN_VERSION_CACHE_TTL_SECONDS, True)
        ]
        assert settings.TOKEN_VERSION_CACHE_TTL_SECONDS == 7 * 24 * 60 * 60

        # Second call: cache hit -> 0 DB queries, 0 Redis writes
        payload = await verify_token(token, "access", db, redis)  # type: ignore[arg-type]
        assert payload["tv"] == 2
        assert db.select_calls == 1
        assert len(redis.set_calls) == 1

        # Stale token rejected directly from Redis cache without DB hit
        stale_token, _ = create_access_token(str(user_id), token_version=1)
        with pytest.raises(TokenAuthError):
            await verify_token(stale_token, "access", db, redis)  # type: ignore[arg-type]
        assert db.select_calls == 1

    asyncio.run(scenario())


def test_verify_token_falls_back_to_db_when_redis_unavailable() -> None:
    async def scenario() -> None:
        user_id = uuid.uuid4()
        redis = FakeRedis()
        redis.fail_reads = True
        db = FakeDbSession(user_id=user_id, token_version=1, is_active=True)

        valid_token, _ = create_access_token(str(user_id), token_version=1)
        stale_token, _ = create_access_token(str(user_id), token_version=0)

        payload = await verify_token(valid_token, "access", db, redis)  # type: ignore[arg-type]
        assert payload["tv"] == 1
        with pytest.raises(TokenAuthError):
            await verify_token(stale_token, "access", db, redis)  # type: ignore[arg-type]
        assert db.select_calls == 2

    asyncio.run(scenario())


def test_concurrent_attacker_request_is_throttled_during_db_logout_and_rejected() -> None:
    async def scenario() -> None:
        user_id = uuid.uuid4()
        redis = FakeRedis()
        redis.store[f"auth:tv:{user_id}"] = "0"

        db = FakeDbSession(user_id=user_id, token_version=0, is_active=True)
        db.allow_update_finish = asyncio.Event()

        stolen_token, _ = create_access_token(str(user_id), token_version=0)

        # Start logout; it acquires auth:revoking:{user_id} and pauses mid-DB-update
        logout_task = asyncio.create_task(
            revoke_user_tokens(user_id, db, redis)  # type: ignore[arg-type]
        )
        await db.update_started.wait()
        assert redis.store.get(f"auth:revoking:{user_id}") == "1"

        # Attacker request arrives while logout is awaiting DB; it must wait, not pass!
        attacker_task = asyncio.create_task(
            verify_token(stolen_token, "access", db, redis)  # type: ignore[arg-type]
        )
        await asyncio.sleep(0.015)
        assert not attacker_task.done()
        assert db.select_calls == 0

        # Let DB commit complete; Redis atomically updates tv=1 and clears revoking gate
        db.allow_update_finish.set()
        new_tv = await logout_task
        assert new_tv == 1
        assert redis.store[f"auth:tv:{user_id}"] == "1"
        assert f"auth:revoking:{user_id}" not in redis.store

        # Throttled attacker request now sees tv=1 and is rejected
        with pytest.raises(TokenAuthError, match="revoked"):
            await attacker_task

    asyncio.run(scenario())


def test_failed_db_logout_releases_gate_so_queued_request_succeeds() -> None:
    async def scenario() -> None:
        user_id = uuid.uuid4()
        redis = FakeRedis()
        redis.store[f"auth:tv:{user_id}"] = "0"

        db = FakeDbSession(user_id=user_id, token_version=0, is_active=True)
        db.allow_update_finish = asyncio.Event()
        db.raise_on_update = RuntimeError("DB deadlock")

        token, _ = create_access_token(str(user_id), token_version=0)

        logout_task = asyncio.create_task(
            revoke_user_tokens(user_id, db, redis)  # type: ignore[arg-type]
        )
        await db.update_started.wait()

        queued_task = asyncio.create_task(
            verify_token(token, "access", db, redis)  # type: ignore[arg-type]
        )
        await asyncio.sleep(0.01)
        assert not queued_task.done()

        db.allow_update_finish.set()
        with pytest.raises(RuntimeError, match="DB deadlock"):
            await logout_task

        assert f"auth:revoking:{user_id}" not in redis.store
        payload = await queued_task
        assert payload["tv"] == 0

    asyncio.run(scenario())


def test_revocation_timeout_returns_503_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "TOKEN_REVOCATION_WAIT_TIMEOUT_SECONDS", 0.02)

    user_id = uuid.uuid4()
    redis = FakeRedis()
    redis.store[f"auth:tv:{user_id}"] = "0"
    redis.store[f"auth:revoking:{user_id}"] = "1"
    db = FakeDbSession(user_id=user_id, token_version=0)

    test_app = FastAPI()

    @test_app.get("/protected")
    async def protected(payload: VerifiedAccessPayload) -> dict[str, Any]:
        return {"sub": payload["sub"], "tv": payload["tv"]}

    async def override_db() -> Any:
        yield db

    async def override_redis() -> Any:
        return redis

    test_app.dependency_overrides[get_db] = override_db
    test_app.dependency_overrides[get_redis] = override_redis

    token, _ = create_access_token(str(user_id), token_version=0)
    with TestClient(test_app) as client:
        response = client.get("/protected", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 503
        assert response.headers["Retry-After"] == "1"

        # Once revocation finishes, stale token gets 401 and new token gets 200
        redis.store.pop(f"auth:revoking:{user_id}", None)
        redis.store[f"auth:tv:{user_id}"] = "1"

        stale_resp = client.get("/protected", headers={"Authorization": f"Bearer {token}"})
        assert stale_resp.status_code == 401

        fresh_token, _ = create_access_token(str(user_id), token_version=1)
        ok_resp = client.get("/protected", headers={"Authorization": f"Bearer {fresh_token}"})
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {"sub": str(user_id), "tv": 1}

    # Direct verify_token also raises TokenRevocationInProgressError on timeout
    redis.store[f"auth:revoking:{user_id}"] = "1"
    with pytest.raises(TokenRevocationInProgressError):
        asyncio.run(verify_token(token, "access", db, redis))  # type: ignore[arg-type]


def test_overlapping_revocations_keep_gate_until_last_completes() -> None:
    async def scenario() -> None:
        user_id = uuid.uuid4()
        redis = FakeRedis()
        redis.store[f"auth:tv:{user_id}"] = "0"

        db = FakeDbSession(user_id=user_id, token_version=0, is_active=True)

        # Acquire two overlapping revocation gates manually via eval to simulate
        # two concurrent logout requests in flight before either commits.
        await redis.eval(_ACQUIRE_REVOKING_SCRIPT, 1, f"auth:revoking:{user_id}", 10)
        await redis.eval(_ACQUIRE_REVOKING_SCRIPT, 1, f"auth:revoking:{user_id}", 10)
        assert redis.store[f"auth:revoking:{user_id}"] == "2"

        # Second revocation commits tv=2 first: gate must stay at 1!
        await redis.eval(
            _COMMIT_REVOCATION_SCRIPT,
            2,
            f"auth:tv:{user_id}",
            f"auth:revoking:{user_id}",
            2,
            settings.TOKEN_VERSION_CACHE_TTL_SECONDS,
        )
        assert redis.store[f"auth:tv:{user_id}"] == "2"
        assert redis.store[f"auth:revoking:{user_id}"] == "1"

        # Older revocation commits tv=1 afterwards: must NOT downgrade tv=2 -> 1!
        await redis.eval(
            _COMMIT_REVOCATION_SCRIPT,
            2,
            f"auth:tv:{user_id}",
            f"auth:revoking:{user_id}",
            1,
            settings.TOKEN_VERSION_CACHE_TTL_SECONDS,
        )
        assert redis.store[f"auth:tv:{user_id}"] == "2"
        assert f"auth:revoking:{user_id}" not in redis.store
        assert db.select_calls == 0

    asyncio.run(scenario())
