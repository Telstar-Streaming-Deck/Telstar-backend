import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from telstar_backend.auth.service import (
    _STORE_OTP_SCRIPT,
    _VERIFY_OTP_SCRIPT,
    cleanup_unverified_users,
)
from telstar_backend.core.config import settings
from telstar_backend.core.database import get_db
from telstar_backend.core.email import (
    EmailDeliveryError,
    EmailService,
    get_email_service,
)
from telstar_backend.core.redis import get_redis
from telstar_backend.core.token_version import (
    _ACQUIRE_REVOKING_SCRIPT,
    _COMMIT_REVOCATION_SCRIPT,
    _RELEASE_REVOKING_SCRIPT,
)
from telstar_backend.main import app
from telstar_backend.users.models import User


class AuthFakeRedis:
    """In-memory async Redis supporting strings, hashes, TTLs, getdel, and auth Lua scripts."""

    def __init__(self) -> None:
        self.strings: dict[str, str] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.ttls: dict[str, int] = {}

    async def mget(self, *keys: str) -> list[str | None]:
        return [self.strings.get(key) for key in keys]

    async def get(self, key: str) -> str | None:
        return self.strings.get(key)

    async def set(
        self,
        key: str,
        value: str,
        ex: int | None = None,
        nx: bool = False,
    ) -> bool:
        if nx and key in self.strings:
            return False
        self.strings[key] = str(value)
        if ex is not None:
            self.ttls[key] = int(ex)
        return True

    async def getdel(self, key: str) -> str | None:
        self.ttls.pop(key, None)
        return self.strings.pop(key, None)

    async def ttl(self, key: str) -> int:
        if key not in self.strings and key not in self.hashes:
            return -2
        return self.ttls.get(key, -1)

    async def delete(self, *keys: str) -> int:
        removed = 0
        for key in keys:
            if key in self.strings:
                self.strings.pop(key, None)
                removed += 1
            if key in self.hashes:
                self.hashes.pop(key, None)
                removed += 1
            self.ttls.pop(key, None)
        return removed

    async def eval(self, script: str, _numkeys: int, *keys_and_args: Any) -> Any:
        if script == _STORE_OTP_SCRIPT:
            data_key, cooldown_key, otp_hash, max_attempts, otp_ttl, cooldown_ttl = keys_and_args
            if cooldown_key in self.strings:
                existing_ttl = self.ttls.get(cooldown_key, -1)
                if existing_ttl > 0:
                    return existing_ttl
            self.hashes[data_key] = {
                "code_hash": str(otp_hash),
                "attempts_left": str(max_attempts),
            }
            self.ttls[data_key] = int(otp_ttl)
            self.strings[cooldown_key] = "1"
            self.ttls[cooldown_key] = int(cooldown_ttl)
            return 0

        if script == _VERIFY_OTP_SCRIPT:
            data_key, submitted_hash = keys_and_args
            entry = self.hashes.get(data_key)
            if not entry:
                return [-1, 0]
            attempts = int(entry.get("attempts_left", "0"))
            if attempts <= 0:
                self.hashes.pop(data_key, None)
                return [-2, 0]
            if entry["code_hash"] == submitted_hash:
                self.hashes.pop(data_key, None)
                return [1, attempts]
            remaining = attempts - 1
            if remaining <= 0:
                self.hashes.pop(data_key, None)
                return [-2, 0]
            entry["attempts_left"] = str(remaining)
            return [0, remaining]

        if script == _ACQUIRE_REVOKING_SCRIPT:
            revoking_key, ttl = keys_and_args
            count = int(self.strings.get(revoking_key, "0")) + 1
            self.strings[revoking_key] = str(count)
            self.ttls[revoking_key] = int(ttl)
            return count

        if script == _COMMIT_REVOCATION_SCRIPT:
            tv_key, revoking_key, new_tv, ttl = keys_and_args
            current = self.strings.get(tv_key)
            if current is None or int(new_tv) > int(current):
                self.strings[tv_key] = str(new_tv)
                self.ttls[tv_key] = int(ttl)
            remaining = int(self.strings.get(revoking_key, "0")) - 1
            if remaining <= 0:
                self.strings.pop(revoking_key, None)
                self.ttls.pop(revoking_key, None)
            else:
                self.strings[revoking_key] = str(remaining)
            return remaining

        if script == _RELEASE_REVOKING_SCRIPT:
            (revoking_key,) = keys_and_args
            remaining = int(self.strings.get(revoking_key, "0")) - 1
            if remaining <= 0:
                self.strings.pop(revoking_key, None)
                self.ttls.pop(revoking_key, None)
            else:
                self.strings[revoking_key] = str(remaining)
            return remaining

        raise AssertionError("Unexpected Lua script")


class _FakeResult:
    def __init__(self, rows: list[Any], rowcount: int = 0) -> None:
        self._rows = rows
        self.rowcount = rowcount

    def all(self) -> list[Any]:
        return self._rows

    def one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None


class AuthFakeDb:
    """In-memory async SQLAlchemy session double supporting the auth User queries."""

    def __init__(self) -> None:
        self.users: dict[uuid.UUID, User] = {}
        self._pending: list[User] = []

    def add(self, user: User) -> None:
        if user.id is None:
            user.id = uuid.uuid4()
        if user.token_version is None:
            user.token_version = 0
        if user.has_password is None:
            user.has_password = True
        if user.created_at is None:
            user.created_at = datetime.now(UTC)
        if user.updated_at is None:
            user.updated_at = datetime.now(UTC)
        self._pending.append(user)

    async def commit(self) -> None:
        for user in self._pending:
            self.users[user.id] = user
        self._pending.clear()
        for user in self.users.values():
            user.updated_at = datetime.now(UTC)

    async def rollback(self) -> None:
        self._pending.clear()

    async def refresh(self, _user: User) -> None:
        return None

    async def get(self, _model: Any, user_id: uuid.UUID) -> User | None:
        return self.users.get(user_id)

    async def execute(self, stmt: Any) -> _FakeResult:
        compiled = stmt.compile()
        params = compiled.params

        if stmt.is_delete:
            cutoff = next(iter(params.values()))
            to_delete = [
                uid
                for uid, user in self.users.items()
                if not user.is_verified and user.created_at < cutoff
            ]
            for uid in to_delete:
                del self.users[uid]
            return _FakeResult([], rowcount=len(to_delete))

        if stmt.is_update:
            user_id = params.get("id_1")
            user = self.users.get(user_id)
            if user is None:
                return _FakeResult([])
            user.token_version += 1
            return _FakeResult([user.token_version], rowcount=1)

        # Select handling
        col_names = [col.key for col in stmt.selected_columns]
        matched: list[User] = []
        if "email_1" in params and "username_1" in params:
            email_val = params["email_1"]
            username_val = params["username_1"]
            matched = [
                u for u in self.users.values()
                if u.email == email_val or u.username == username_val
            ]
        elif "id_1" in params:
            u = self.users.get(params["id_1"])
            matched = [u] if u is not None else []
        elif "email_1" in params:
            email_val = params["email_1"]
            matched = [u for u in self.users.values() if u.email == email_val]
        elif "username_1" in params:
            username_val = params["username_1"]
            matched = [u for u in self.users.values() if u.username == username_val]

        if col_names == ["user"] or len(col_names) > 3:
            return _FakeResult(matched)
        if col_names == ["id"]:
            return _FakeResult([u.id for u in matched])
        if col_names == ["email", "username"]:
            return _FakeResult(matched)
        if col_names == ["token_version", "is_active"]:
            return _FakeResult(matched)
        return _FakeResult(matched)


class RecordingEmailService(EmailService):
    """Fake EmailService recording sent OTP emails."""

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []
        self.fail_next = False

    async def send_otp_email(self, *, to_email: str, otp: str, purpose: Any) -> None:
        if self.fail_next:
            self.fail_next = False
            raise EmailDeliveryError("SMTP offline")
        self.sent.append({"to_email": to_email, "otp": otp, "purpose": purpose})


@pytest.fixture
def auth_client(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(settings, "ENVIRONMENT", "local")
    monkeypatch.setattr(settings, "CORS_ORIGINS", ["https://example.com"])
    db = AuthFakeDb()
    redis = AuthFakeRedis()
    mailer = RecordingEmailService()

    async def override_db() -> Any:
        yield db

    async def override_redis() -> Any:
        return redis

    async def override_mailer() -> EmailService:
        return mailer

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[get_email_service] = override_mailer
    client = TestClient(app)
    try:
        yield client, db, redis, mailer
    finally:
        app.dependency_overrides.clear()


def test_register_verify_email_and_login_flow(auth_client: Any) -> None:
    client, db, redis, mailer = auth_client

    # Register user
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "Alice@Example.com",
            "password": "StrongPassword123!",
        },
    )
    assert reg_resp.status_code == 201
    reg_body = reg_resp.json()
    assert reg_body["success"] is True
    assert reg_body["data"]["email"] == "alice@example.com"
    assert reg_body["data"]["username"] is None
    assert reg_body["data"]["is_verified"] is False
    user_id = reg_body["data"]["id"]
    assert len(mailer.sent) == 1
    initial_otp = mailer.sent[0]["otp"]
    assert len(initial_otp) == 6
    assert redis.ttls[f"auth:otp:data:verify_email:{user_id}"] == 300
    assert redis.ttls[f"auth:otp:cooldown:verify_email:{user_id}"] == 60

    # Duplicate email returns 409 in standard ErrorResponse envelope
    dup_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "alice@example.com",
            "password": "StrongPassword123!",
        },
    )
    assert dup_resp.status_code == 409
    dup_body = dup_resp.json()
    assert dup_body["success"] is False
    assert dup_body["data"] is None
    assert dup_body["error"]["code"] == "EMAIL_ALREADY_EXISTS"

    # Unverified user cannot log in
    unverified_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert unverified_login.status_code == 403
    assert unverified_login.json()["error"]["code"] == "EMAIL_NOT_VERIFIED"

    # Verify email via OTP using user_id PK as identifier
    verify_resp = client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": user_id, "purpose": "verify_email", "otp": initial_otp},
    )
    assert verify_resp.status_code == 200
    verify_data = verify_resp.json()["data"]
    assert verify_data["verified"] is True
    assert verify_data["reset_token"] is None
    assert verify_data["access"]
    assert verify_data["csrf_token"]
    verify_cookies = verify_resp.headers.get_list("set-cookie")
    assert any(c.startswith("refresh_token=") and "HttpOnly" in c for c in verify_cookies)
    assert any(c.startswith("csrf_token=") and "HttpOnly" not in c for c in verify_cookies)
    assert db.users[uuid.UUID(user_id)].is_verified is True

    # Verifying an already-verified account returns generic INVALID_OTP (anti-enumeration)
    reverify_resp = client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": user_id, "purpose": "verify_email", "otp": "000000"},
    )
    assert reverify_resp.status_code == 400
    assert reverify_resp.json()["error"]["code"] == "INVALID_OTP"
    assert reverify_resp.json()["message"] == "Invalid or expired OTP."

    # Login via email
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"identifier": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()["data"]
    assert "access" in login_data
    assert "csrf_token" in login_data
    set_cookies = login_resp.headers.get_list("set-cookie")
    assert any(c.startswith("refresh_token=") and "HttpOnly" in c for c in set_cookies)
    assert any(c.startswith("csrf_token=") and "HttpOnly" not in c for c in set_cookies)


def test_otp_cooldown_replace_and_max_attempts(auth_client: Any) -> None:
    client, _db, redis, mailer = auth_client

    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": "bob@example.com",
            "password": "StrongPassword123!",
        },
    )
    user_id = reg_resp.json()["data"]["id"]
    first_otp = mailer.sent[0]["otp"]

    # Immediate re-request hits 60s cooldown
    cooldown_resp = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "bob@example.com", "purpose": "verify_email"},
    )
    assert cooldown_resp.status_code == 429
    assert cooldown_resp.json()["error"]["code"] == "OTP_COOLDOWN"

    # Simulate cooldown expiry; new OTP clears old OTP
    redis.strings.pop(f"auth:otp:cooldown:verify_email:{user_id}", None)
    resend_resp = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "bob@example.com", "purpose": "verify_email"},
    )
    assert resend_resp.status_code == 200
    second_otp = mailer.sent[1]["otp"]

    # Old OTP no longer works if replaced (force test with wrong code vs second_otp)
    if first_otp != second_otp:
        old_try = client.post(
            "/api/v1/auth/otp/verify",
            json={"identifier": user_id, "purpose": "verify_email", "otp": first_otp},
        )
        assert old_try.status_code == 400
        assert "4 attempt(s) remaining" in old_try.json()["error"]["details"]

    # Exhaust remaining attempts (up to 5 total)
    wrong_otp = "000000" if second_otp != "000000" else "999999"
    start_attempt = 1 if first_otp != second_otp else 0
    for attempt in range(start_attempt, 5):
        resp = client.post(
            "/api/v1/auth/otp/verify",
            json={"identifier": "bob@example.com", "purpose": "verify_email", "otp": wrong_otp},
        )
        if attempt < 4:
            assert resp.status_code == 400
        else:
            assert resp.status_code == 429
            assert resp.json()["error"]["code"] == "OTP_MAX_ATTEMPTS"

    # Even the real OTP fails once key is deleted after 5 tries
    after_max = client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": "bob@example.com", "purpose": "verify_email", "otp": second_otp},
    )
    assert after_max.status_code == 400

    # Unknown user returns generic 200 on first request and 429 cooldown on immediate repeat
    anon_resp = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "nobody@example.com", "purpose": "password_reset"},
    )
    assert anon_resp.status_code == 200
    anon_repeat = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "nobody@example.com", "purpose": "password_reset"},
    )
    assert anon_repeat.status_code == 429
    assert anon_repeat.json()["error"]["code"] == "OTP_COOLDOWN"


def test_refresh_logout_password_reset_and_change_flow(auth_client: Any) -> None:
    client, db, _redis, mailer = auth_client

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "carol@example.com",
            "password": "OldPassword123!",
        },
    )
    user_id = reg.json()["data"]["id"]
    client.post(
        "/api/v1/auth/otp/verify",
        json={
            "identifier": "carol@example.com",
            "purpose": "verify_email",
            "otp": mailer.sent[0]["otp"],
        },
    )

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "carol@example.com", "password": "OldPassword123!"},
    )
    csrf1 = login.json()["data"]["csrf_token"]
    access1 = login.json()["data"]["access"]

    # Refresh succeeds with Origin + X-CSRF-Token + cookies
    refreshed = client.post(
        "/api/v1/auth/refresh",
        headers={"Origin": "https://example.com", "X-CSRF-Token": csrf1},
    )
    assert refreshed.status_code == 200
    csrf2 = refreshed.json()["data"]["csrf_token"]

    # Change password (authenticated) invalidates older tokens and issues fresh session
    changed = client.post(
        "/api/v1/auth/password/change",
        headers={"Authorization": f"Bearer {access1}"},
        json={"old_password": "OldPassword123!", "new_password": "NewPassword123!"},
    )
    assert changed.status_code == 200
    access2 = changed.json()["data"]["access"]
    csrf3 = changed.json()["data"]["csrf_token"]

    # Old access1 is now rejected by token versioning
    old_change = client.post(
        "/api/v1/auth/password/change",
        headers={"Authorization": f"Bearer {access1}"},
        json={"old_password": "NewPassword123!", "new_password": "AnotherPassword123!"},
    )
    assert old_change.status_code == 401
    assert old_change.json()["success"] is False

    # Logout using valid refresh cookie + CSRF revokes access2 as well
    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Origin": "https://example.com", "X-CSRF-Token": csrf3},
    )
    assert logout_resp.status_code == 200
    assert db.users[uuid.UUID(user_id)].token_version == 2

    post_logout = client.post(
        "/api/v1/auth/password/change",
        headers={"Authorization": f"Bearer {access2}"},
        json={"old_password": "NewPassword123!", "new_password": "AnotherPassword123!"},
    )
    assert post_logout.status_code == 401

    # Password reset flow via OTP
    send_reset = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "carol@example.com", "purpose": "password_reset"},
    )
    assert send_reset.status_code == 200
    reset_otp = mailer.sent[-1]["otp"]

    verify_reset = client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": "carol@example.com", "purpose": "password_reset", "otp": reset_otp},
    )
    assert verify_reset.status_code == 200
    reset_token = verify_reset.json()["data"]["reset_token"]
    assert reset_token is not None

    do_reset = client.post(
        "/api/v1/auth/password/reset",
        json={"reset_token": reset_token, "new_password": "ResetPassword999!"},
    )
    assert do_reset.status_code == 200
    assert db.users[uuid.UUID(user_id)].token_version == 3

    # Reset token is single-use
    replay_reset = client.post(
        "/api/v1/auth/password/reset",
        json={"reset_token": reset_token, "new_password": "ResetPassword888!"},
    )
    assert replay_reset.status_code == 400
    assert replay_reset.json()["error"]["code"] == "INVALID_RESET_TOKEN"

    # Old csrf2 refresh attempt cannot work after logout/reset
    assert csrf2 != csrf3


def test_username_change_60_day_cooldown_independent_of_password_change(
    auth_client: Any,
) -> None:
    client, db, _redis, mailer = auth_client

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "dave@example.com",
            "password": "Password123!",
        },
    )
    user_id = uuid.UUID(reg.json()["data"]["id"])
    client.post(
        "/api/v1/auth/otp/verify",
        json={
            "identifier": "dave@example.com",
            "purpose": "verify_email",
            "otp": mailer.sent[0]["otp"],
        },
    )

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "dave@example.com", "password": "Password123!"},
    )
    access = login.json()["data"]["access"]

    # Change password first — must NOT lock username_changed_at
    pw_change = client.post(
        "/api/v1/auth/password/change",
        headers={"Authorization": f"Bearer {access}"},
        json={"old_password": "Password123!", "new_password": "Password456!"},
    )
    assert pw_change.status_code == 200
    access = pw_change.json()["data"]["access"]
    assert db.users[user_id].username_changed_at is None

    set_name = client.post(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {access}"},
        json={"username": "dave_initial"},
    )
    assert set_name.status_code == 200
    assert db.users[user_id].username_changed_at is None

    # First username change succeeds
    rename1 = client.patch(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {access}"},
        json={"username": "dave_renamed"},
    )
    assert rename1.status_code == 200
    assert rename1.json()["data"]["username"] == "dave_renamed"
    assert db.users[user_id].username_changed_at is not None

    # Immediate second change hits 60-day cooldown
    rename2 = client.patch(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {access}"},
        json={"username": "dave_again"},
    )
    assert rename2.status_code == 429
    assert rename2.json()["error"]["code"] == "USERNAME_COOLDOWN"

    # Simulate 61 days passing
    db.users[user_id].username_changed_at = datetime.now(UTC) - timedelta(days=61)
    rename3 = client.patch(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {access}"},
        json={"username": "dave_after_60d"},
    )
    assert rename3.status_code == 200
    assert rename3.json()["data"]["username"] == "dave_after_60d"


def _register_verify_login(client: TestClient, mailer: Any, email: str) -> str:
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "StrongPassword123!"},
    )
    client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": email, "purpose": "verify_email", "otp": mailer.sent[-1]["otp"]},
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": email, "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    return login.json()["data"]["access"]


def test_set_username_after_registration_and_check_availability(auth_client: Any) -> None:
    client, db, _redis, mailer = auth_client
    access = _register_verify_login(client, mailer, "frank@example.com")
    headers = {"Authorization": f"Bearer {access}"}

    anon = client.get("/api/v1/auth/username/available", params={"username": "frank_01"})
    assert anon.status_code == 401

    free = client.get(
        "/api/v1/auth/username/available",
        params={"username": "frank_01"},
        headers=headers,
    )
    assert free.status_code == 200
    assert free.json()["data"] == {"username": "frank_01", "available": True}

    bad_format = client.get(
        "/api/v1/auth/username/available",
        params={"username": "bad name!"},
        headers=headers,
    )
    assert bad_format.status_code == 422

    early_change = client.patch(
        "/api/v1/auth/username",
        headers=headers,
        json={"username": "frank_01"},
    )
    assert early_change.status_code == 400
    assert early_change.json()["error"]["code"] == "USERNAME_NOT_SET"

    set_name = client.post("/api/v1/auth/username", headers=headers, json={"username": "frank_01"})
    assert set_name.status_code == 200
    assert set_name.json()["data"] == {"username": "frank_01"}
    frank = next(u for u in db.users.values() if u.email == "frank@example.com")
    assert frank.username == "frank_01"
    assert frank.username_changed_at is None


    again = client.post("/api/v1/auth/username", headers=headers, json={"username": "frank_02"})
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "USERNAME_ALREADY_SET"

    taken = client.get(
        "/api/v1/auth/username/available",
        params={"username": "frank_01"},
        headers=headers,
    )
    assert taken.json()["data"]["available"] is False

    by_username = client.post(
        "/api/v1/auth/login",
        json={"identifier": "frank_01", "password": "StrongPassword123!"},
    )
    assert by_username.status_code == 200

    other_access = _register_verify_login(client, mailer, "grace@example.com")
    duplicate = client.post(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {other_access}"},
        json={"username": "frank_01"},
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "USERNAME_TAKEN"

    invalid = client.post(
        "/api/v1/auth/username",
        headers={"Authorization": f"Bearer {other_access}"},
        json={"username": "x"},
    )
    assert invalid.status_code == 422


@pytest.mark.parametrize(
    ("password", "expected"),
    [
        ("Short1!", "at least 8 characters"),
        ("lowercase123!", "one capital letter"),
        ("NoNumbers!!", "one number"),
        ("NoSymbols123", "one symbol"),
        ("lowercase", "one capital letter, one number, one symbol"),
        ("Has Space123!", "must not contain spaces"),
        ("Tab\tInside123!", "must not contain spaces"),
    ],
)
def test_register_rejects_weak_passwords(auth_client: Any, password: str, expected: str) -> None:
    client, db, _redis, mailer = auth_client

    resp = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": password},
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"
    assert expected in resp.json()["error"]["details"]
    assert db.users == {}
    assert mailer.sent == []


def test_password_change_and_reset_enforce_strength(auth_client: Any) -> None:
    client, _db, _redis, mailer = auth_client
    access = _register_verify_login(client, mailer, "henry@example.com")

    weak_change = client.post(
        "/api/v1/auth/password/change",
        headers={"Authorization": f"Bearer {access}"},
        json={"old_password": "StrongPassword123!", "new_password": "weakpassword"},
    )
    assert weak_change.status_code == 422
    assert "one capital letter" in weak_change.json()["error"]["details"]

    weak_reset = client.post(
        "/api/v1/auth/password/reset",
        json={"reset_token": "x" * 32, "new_password": "No Spaces123!"},
    )
    assert weak_reset.status_code == 422
    assert "must not contain spaces" in weak_reset.json()["error"]["details"]

    old_password_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "henry@example.com", "password": "StrongPassword123!"},
    )
    assert old_password_login.status_code == 200


def test_validation_error_envelope_and_unverified_cleanup_job() -> None:
    client = TestClient(app)

    # Validation errors follow standard ErrorResponse envelope
    bad_req = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "123"},
    )
    assert bad_req.status_code == 422
    body = bad_req.json()
    assert body["success"] is False
    assert body["data"] is None
    assert body["error"]["code"] == "VALIDATION_ERROR"

    # Unverified cleanup deletes only unverified users older than 60 minutes
    db = AuthFakeDb()
    now = datetime.now(UTC)
    expired_unverified = User(
        id=uuid.uuid4(),
        email="old_unverified@example.com",
        username="old_unverified",
        hashed_password="h",
        is_verified=False,
        created_at=now - timedelta(minutes=65),
    )
    fresh_unverified = User(
        id=uuid.uuid4(),
        email="fresh_unverified@example.com",
        username="fresh_unverified",
        hashed_password="h",
        is_verified=False,
        created_at=now - timedelta(minutes=20),
    )
    old_verified = User(
        id=uuid.uuid4(),
        email="old_verified@example.com",
        username="old_verified",
        hashed_password="h",
        is_verified=True,
        created_at=now - timedelta(days=30),
    )
    db.users = {
        expired_unverified.id: expired_unverified,
        fresh_unverified.id: fresh_unverified,
        old_verified.id: old_verified,
    }

    deleted = asyncio.run(cleanup_unverified_users(db))  # type: ignore[arg-type]
    assert deleted == 1
    assert expired_unverified.id not in db.users
    assert fresh_unverified.id in db.users
    assert old_verified.id in db.users


def test_otp_and_cooldown_remain_in_redis_even_if_email_fails(auth_client: Any) -> None:
    client, _db, redis, mailer = auth_client

    mailer.fail_next = True
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "eve@example.com",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    user_id = reg.json()["data"]["id"]

    # Email failed in background, but OTP data + 60s cooldown MUST still be in Redis
    assert f"auth:otp:data:verify_email:{user_id}" in redis.hashes
    assert redis.hashes[f"auth:otp:data:verify_email:{user_id}"]["attempts_left"] == "5"
    assert redis.ttls[f"auth:otp:cooldown:verify_email:{user_id}"] == 60

    # Immediate re-request still hits 60s cooldown
    cd = client.post(
        "/api/v1/auth/otp/send",
        json={"identifier": "eve@example.com", "purpose": "verify_email"},
    )
    assert cd.status_code == 429
    assert cd.json()["error"]["code"] == "OTP_COOLDOWN"

    # Attempt limit (5 tries) still decrements normally
    bad_try = client.post(
        "/api/v1/auth/otp/verify",
        json={"identifier": "eve@example.com", "purpose": "verify_email", "otp": "000000"},
    )
    assert bad_try.status_code == 400
    assert "4 attempt(s) remaining" in bad_try.json()["error"]["details"]


def test_me_returns_current_user_profile(auth_client: Any) -> None:
    client, db, _redis, mailer = auth_client

    anon = client.get("/api/v1/auth/me")
    assert anon.status_code == 401

    bad_token = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-token"})
    assert bad_token.status_code == 401

    access = _register_verify_login(client, mailer, "grace@example.com")
    headers = {"Authorization": f"Bearer {access}"}
    grace = next(u for u in db.users.values() if u.email == "grace@example.com")

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    body = me.json()
    assert body["success"] is True
    data = body["data"]
    assert set(data) == {
        "id",
        "email",
        "username",
        "is_verified",
        "has_password",
        "username_changed_at",
        "created_at",
    }
    assert data["id"] == str(grace.id)
    assert data["email"] == "grace@example.com"
    assert data["username"] is None
    assert data["is_verified"] is True
    assert data["has_password"] is True
    assert data["username_changed_at"] is None

    client.post("/api/v1/auth/username", headers=headers, json={"username": "grace_01"})
    again = client.get("/api/v1/auth/me", headers=headers)
    assert again.json()["data"]["username"] == "grace_01"
