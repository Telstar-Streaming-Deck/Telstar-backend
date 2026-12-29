import re
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, EmailStr, Field

from telstar_backend.core.email import OtpPurpose
from telstar_backend.users.models import USERNAME_PATTERN

_PASSWORD_RULES = (
    (re.compile(r"[A-Z]"), "one capital letter"),
    (re.compile(r"[0-9]"), "one number"),
    (re.compile(r"[^A-Za-z0-9\s]"), "one symbol"),
)
_WHITESPACE_REGEX = re.compile(r"\s")


def _validate_password_strength(value: str) -> str:
    if _WHITESPACE_REGEX.search(value):
        raise ValueError("Password must not contain spaces.")
    missing = [label for pattern, label in _PASSWORD_RULES if not pattern.search(value)]
    if missing:
        raise ValueError(f"Password must contain at least {', '.join(missing)}.")
    return value


StrongPassword = Annotated[
    str,
    Field(min_length=8, max_length=128),
    AfterValidator(_validate_password_strength),
]


class RegisterRequest(BaseModel):
    """Request payload for user registration."""

    email: EmailStr
    password: StrongPassword


class LoginRequest(BaseModel):
    """Request payload for login using username or email plus password."""

    identifier: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class _IdentifierInput(BaseModel):
    """Base schema accepting a single identifier (username, email, or UUID PK)."""

    identifier: str = Field(min_length=1, max_length=255)

    def resolve_lookup(self) -> tuple[Literal["id", "email", "username"], uuid.UUID | str]:
        """Resolve `identifier` into `(column_kind, normalized_value)`."""
        raw = self.identifier.strip()
        try:
            return "id", uuid.UUID(raw)
        except ValueError:
            pass
        if "@" in raw:
            return "email", raw.lower()
        return "username", raw


class OtpSendRequest(_IdentifierInput):
    """Request payload for sending an OTP for email verification or password reset."""

    purpose: OtpPurpose


class OtpVerifyRequest(_IdentifierInput):
    """Request payload for verifying a 6-digit OTP."""

    purpose: OtpPurpose
    otp: str = Field(pattern=r"^\d{6}$")


class PasswordResetRequest(BaseModel):
    """Request payload for resetting password using a single-use reset token."""

    reset_token: str = Field(min_length=16, max_length=256)
    new_password: StrongPassword


class PasswordChangeRequest(BaseModel):
    """Request payload for authenticated password changes."""

    old_password: str = Field(min_length=1, max_length=128)
    new_password: StrongPassword


class UsernameSetRequest(BaseModel):
    username: str = Field(min_length=3, max_length=30, pattern=USERNAME_PATTERN)


class UsernameChangeRequest(BaseModel):
    """Request payload for authenticated username changes."""

    username: str = Field(min_length=3, max_length=30, pattern=USERNAME_PATTERN)


class UserPublicData(BaseModel):
    """Public user attributes returned after registration or profile updates."""

    id: uuid.UUID
    email: str
    username: str | None = None
    is_verified: bool


class UserProfileData(BaseModel):
    id: uuid.UUID
    email: str
    username: str | None = None
    is_verified: bool
    has_password: bool
    username_changed_at: datetime | None = None
    created_at: datetime


class AccessTokenData(BaseModel):
    """Token payload returned in body on login, refresh, and password change."""

    access: str
    csrf_token: str


class OtpVerifyData(BaseModel):
    """Result payload returned after verifying an OTP."""

    verified: bool
    reset_token: str | None = None
    access: str | None = None
    csrf_token: str | None = None


class UsernameChangeData(BaseModel):
    """Result payload returned after updating username."""

    username: str
    username_changed_at: datetime


class UsernameAvailabilityData(BaseModel):
    username: str
    available: bool


class UsernameSetData(BaseModel):
    username: str
