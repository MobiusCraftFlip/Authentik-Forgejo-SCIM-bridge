# SPDX-License-Identifier: GPL-3.0-or-later
"""PostgreSQL state store models (async SQLAlchemy)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

JSONType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


class UserMapping(TimestampMixin, Base):
    """A SCIM user managed by the bridge, linked to exactly one Forgejo user."""

    __tablename__ = "user_mappings"

    scim_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    external_id: Mapped[str | None] = mapped_column(String(255), index=True)
    scim_user_name: Mapped[str] = mapped_column(String(255))
    forgejo_username: Mapped[str] = mapped_column(String(64))
    forgejo_username_lower: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    forgejo_login_name: Mapped[str | None] = mapped_column(String(255))
    forgejo_user_id: Mapped[int | None] = mapped_column(Integer)
    adopted: Mapped[bool] = mapped_column(Boolean, default=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    deleted: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    # SCIM attributes echoed back to the client (name, displayName, emails, ...)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    # {"lockout": {"status": "done", "at": ...}, "access": {...}, ...}
    offboarding_state: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class GroupMapping(TimestampMixin, Base):
    __tablename__ = "group_mappings"

    scim_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    external_id: Mapped[str | None] = mapped_column(String(255), index=True)
    display_name: Mapped[str] = mapped_column(String(255), index=True)
    forge_targets: Mapped[list[dict[str, str]]] = mapped_column(JSONType, default=list)
    needs_reconcile: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    reconcile_attempts: Mapped[int] = mapped_column(Integer, default=0)


class GroupMembership(TimestampMixin, Base):
    __tablename__ = "group_memberships"
    __table_args__ = (UniqueConstraint("scim_group_id", "scim_user_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scim_group_id: Mapped[str] = mapped_column(
        ForeignKey("group_mappings.scim_id", ondelete="CASCADE"), index=True
    )
    scim_user_id: Mapped[str] = mapped_column(
        ForeignKey("user_mappings.scim_id", ondelete="CASCADE"), index=True
    )
    # last reconciliation outcome for this membership: {"status": ..., "at": ..., "errors": [...]}
    reconcile_state: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)


class ForgeGrant(Base):
    """Ledger of Forgejo access granted (or adopted) by the bridge on behalf of a SCIM group.

    The bridge only ever removes access that has a row here, and never removes access that was
    ``preexisting`` before the bridge first touched it.
    """

    __tablename__ = "forge_grants"
    __table_args__ = (UniqueConstraint("scim_group_id", "scim_user_id", "target_type", "target"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scim_group_id: Mapped[str] = mapped_column(String(64), index=True)
    scim_user_id: Mapped[str] = mapped_column(String(64), index=True)
    forgejo_username: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str] = mapped_column(String(8))  # "team" | "repo"
    target: Mapped[str] = mapped_column(String(255))  # "org/team" | "owner/repo"
    permission: Mapped[str | None] = mapped_column(String(8))
    forgejo_team_id: Mapped[int | None] = mapped_column(Integer)
    preexisting: Mapped[bool] = mapped_column(Boolean, default=False)
    previous_permission: Mapped[str | None] = mapped_column(String(8))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
