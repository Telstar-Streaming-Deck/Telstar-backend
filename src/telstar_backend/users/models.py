import re
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    func,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column, validates

from telstar_backend.core.database import Base

USERNAME_PATTERN = r"^[a-zA-Z0-9_]{3,30}$"
EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"

USERNAME_REGEX = re.compile(USERNAME_PATTERN)
EMAIL_REGEX = re.compile(EMAIL_PATTERN)


class User(Base):
    """Application user account."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            f"username ~ '{USERNAME_PATTERN}'",
            name="ck_users_username_format",
        ),
        CheckConstraint(
            f"email ~* '{EMAIL_PATTERN}'",
            name="ck_users_email_format",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False,
    )
    username: Mapped[str | None] = mapped_column(
        String(30),
        unique=True,
        index=True,
        nullable=True,
    )
    hashed_password: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )
    has_password: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=true(),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=true(),
        nullable=False,
    )
    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )
    token_version: Mapped[int] = mapped_column(
        Integer,
        default=0,
        server_default="0",
        nullable=False,
    )
    username_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        default=None,
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    @validates("username")
    def validate_username(self, _key: str, value: str | None) -> str | None:
        """Validate username against the allowed pattern."""
        if value is None:
            return None
        cleaned = value.strip()
        if not USERNAME_REGEX.fullmatch(cleaned):
            raise ValueError(
                "Username must be 3-30 characters and contain only letters, digits, or underscores."
            )
        return cleaned

    @validates("email")
    def validate_email(self, _key: str, value: str) -> str:
        """Normalize and validate email format."""
        cleaned = value.strip().lower()
        if not EMAIL_REGEX.fullmatch(cleaned):
            raise ValueError("Invalid email address format.")
        return cleaned

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r}>"


class OAuthAccount(Base):
    __tablename__ = "oauth_accounts"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "provider_user_id",
            name="uq_oauth_accounts_provider_user",
        ),
        UniqueConstraint("user_id", "provider", name="uq_oauth_accounts_user_provider"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )
    provider_user_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )
    provider_login: Mapped[str | None] = mapped_column(
        String(64),
        default=None,
        nullable=True,
    )
    email: Mapped[str | None] = mapped_column(
        String(255),
        default=None,
        nullable=True,
    )
    access_token_enc: Mapped[str | None] = mapped_column(Text, default=None, nullable=True)
    refresh_token_enc: Mapped[str | None] = mapped_column(Text, default=None, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        default=None,
        nullable=True,
    )
    scopes: Mapped[str | None] = mapped_column(Text, default=None, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<OAuthAccount provider={self.provider!r} user_id={self.user_id}>"
