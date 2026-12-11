import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field

from telstar_backend.core.email import OtpPurpose
from telstar_backend.users.models import USERNAME_PATTERN


class RegisterRequest(BaseModel):
    """Request payload for user registration."""

    email: EmailStr
    username: str = Field(min_length=3, max_length=30, pattern=USERNAME_PATTERN)
    password: str = Field(min_length=8, max_length=128)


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
    new_password: str = Field(min_length=8, max_length=128)


class PasswordChangeRequest(BaseModel):
    """Request payload for authenticated password changes."""

    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class UsernameChangeRequest(BaseModel):
    """Request payload for authenticated username changes."""

    username: str = Field(min_length=3, max_length=30, pattern=USERNAME_PATTERN)


class UserPublicData(BaseModel):
    """Public user attributes returned after registration or profile updates."""

    id: uuid.UUID
    email: str
    username: str
    is_verified: bool


class AccessTokenData(BaseModel):
    """Token payload returned in body on login, refresh, and password change."""

    access: str
    csrf_token: str


class OtpVerifyData(BaseModel):
    """Result payload returned after verifying an OTP."""

    verified: bool
    reset_token: str | None = None


class UsernameChangeData(BaseModel):
    """Result payload returned after updating username."""

    username: str
    username_changed_at: datetime
