import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    false,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from telstar_backend.core.database import Base

MAX_PROFILES_PER_USER = 10
MAX_PAGES_PER_PROFILE = 10
MAX_ROWS = 6
MAX_COLS = 8
DEFAULT_ROWS = 3
DEFAULT_COLS = 5


class DeckProfile(Base):

    __tablename__ = "deck_profiles"
    __table_args__ = (
        Index(
            "uq_deck_profiles_user_default",
            "user_id",
            unique=True,
            postgresql_where=text("is_default"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(50), nullable=False)
    theme: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default=text("'{}'::jsonb"), nullable=False
    )
    is_default: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    pages: Mapped[list[DeckPage]] = relationship(
        back_populates="profile",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="DeckPage.position",
    )


class DeckPage(Base):
    __tablename__ = "deck_pages"
    __table_args__ = (
        UniqueConstraint(
            "profile_id",
            "position",
            name="uq_deck_pages_profile_position",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint("position >= 0", name="ck_deck_pages_position"),
        CheckConstraint(f"rows BETWEEN 1 AND {MAX_ROWS}", name="ck_deck_pages_rows"),
        CheckConstraint(f"cols BETWEEN 1 AND {MAX_COLS}", name="ck_deck_pages_cols"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    profile_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("deck_profiles.id", ondelete="CASCADE"),
        nullable=False,
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(50), nullable=False)
    rows: Mapped[int] = mapped_column(Integer, default=DEFAULT_ROWS, nullable=False)
    cols: Mapped[int] = mapped_column(Integer, default=DEFAULT_COLS, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    profile: Mapped[DeckProfile] = relationship(back_populates="pages")
    buttons: Mapped[list[DeckButton]] = relationship(
        back_populates="page",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="(DeckButton.row, DeckButton.col)",
    )


class DeckButton(Base):

    __tablename__ = "deck_buttons"
    __table_args__ = (
        UniqueConstraint(
            "page_id",
            "row",
            "col",
            name="uq_deck_buttons_page_cell",
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint(f"row BETWEEN 0 AND {MAX_ROWS - 1}", name="ck_deck_buttons_row"),
        CheckConstraint(f"col BETWEEN 0 AND {MAX_COLS - 1}", name="ck_deck_buttons_col"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    page_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("deck_pages.id", ondelete="CASCADE"),
        nullable=False,
    )
    row: Mapped[int] = mapped_column(Integer, nullable=False)
    col: Mapped[int] = mapped_column(Integer, nullable=False)
    label: Mapped[str] = mapped_column(
        String(40), default="", server_default="", nullable=False
    )
    icon: Mapped[str | None] = mapped_column(String(64), default=None, nullable=True)
    color: Mapped[str | None] = mapped_column(String(7), default=None, nullable=True)
    action: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )

    page: Mapped[DeckPage] = relationship(back_populates="buttons")
