# SPDX-License-Identifier: GPL-3.0-or-later
"""SCIM resource operations for Users and Groups."""

from __future__ import annotations

import uuid
from typing import Any

from scim2_models import Group, User
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import audit
from .config import Settings
from .forge_targets import ForgeTargetError, parse_forge_targets
from .forgejo import ForgejoClient
from .grants import GrantEngine
from .lifecycle import Lifecycle, offboarding_complete, retryable
from .models import ForgeGrant, GroupMapping, GroupMembership, UserMapping
from .scim import (
    USER_ATTRIBUTES,
    ForgeGroupExtension,
    ScimError,
    ScimGroup,
    ScimUser,
    apply_patch,
    dump,
    group_model,
    normalize_patch,
    parse_eq_filter,
    parse_group,
    parse_user,
    render_group,
    render_user,
    user_model,
)
from .username import normalize_username


def _primary_email(user: User) -> str | None:
    emails = [e for e in (user.emails or []) if e.value]
    primary = next((e for e in emails if e.primary), emails[0] if emails else None)
    return str(primary.value) if primary else None


def _full_name(user: User) -> str:
    if user.display_name:
        return user.display_name
    if user.name:
        if user.name.formatted:
            return user.name.formatted
        return " ".join(p for p in (user.name.given_name, user.name.family_name) if p)
    return ""


def _stored_attributes(user: User) -> dict[str, Any]:
    data = dump(user)
    return {k: v for k, v in data.items() if k in USER_ATTRIBUTES}


class ScimService:
    def __init__(
        self, session: AsyncSession, forgejo: ForgejoClient, settings: Settings, base_url: str = ""
    ):
        self.session = session
        self.forgejo = forgejo
        self.settings = settings
        self.base_url = base_url
        self.grants = GrantEngine(session, forgejo, settings)
        self.lifecycle = Lifecycle(session, forgejo, settings, self.grants)

    # ===================================================================== users ========

    async def _user(self, scim_id: str) -> UserMapping:
        user = await self.session.get(UserMapping, scim_id)
        if user is None or user.deleted:
            raise ScimError(404, f"User {scim_id} not found")
        return user

    def _username(self, user: User) -> str:
        if not user.user_name:
            raise ScimError(400, "userName is required", "invalidValue")
        try:
            return normalize_username(user.user_name)
        except ValueError as e:
            raise ScimError(400, str(e), "invalidValue") from e

    def _login_name(self, external_id: str | None, user_name: str | None, username: str) -> str:
        """Forgejo `login_name` for a managed user: must equal the OIDC `sub` claim."""
        if self.settings.forgejo_login_name_attribute == "externalId" and external_id:
            return external_id
        return user_name or username

    async def _ensure_login_name(self, user: UserMapping, desired: str) -> None:
        """Align the Forgejo `login_name` with the OIDC subject so logins need no linking."""
        if (
            self.settings.forgejo_auth_source_id is None
            or not desired
            or user.forgejo_login_name == desired
            or self.settings.is_protected(user.forgejo_username)
        ):
            return
        if not await self.lifecycle.still_managed(user, action="set_login_name"):
            return
        before = user.forgejo_login_name
        await self.forgejo.edit_user(user.forgejo_username, login_name=desired)
        user.forgejo_login_name = desired
        audit(
            "user.login_name_updated",
            scim_user_id=user.scim_id,
            forgejo_username=user.forgejo_username,
            before={"login_name": before},
            after={"login_name": desired},
            reason="align with OIDC subject",
        )

    async def get_user(self, scim_id: str) -> dict[str, Any]:
        return render_user(await self._user(scim_id), self.base_url)

    async def list_users(self, flt: str | None, start: int, count: int) -> tuple[list[dict], int]:
        stmt = select(UserMapping).where(UserMapping.deleted.is_(False))
        if flt:
            attr, value = parse_eq_filter(flt, ScimUser)
            a = attr.lower()
            if a == "username":
                try:
                    norm = normalize_username(value).lower()
                except ValueError:
                    return [], 0
                stmt = stmt.where(
                    (func.lower(UserMapping.scim_user_name) == value.lower())
                    | (UserMapping.forgejo_username_lower == norm)
                )
            elif a == "externalid":
                stmt = stmt.where(UserMapping.external_id == value)
            elif a == "id":
                stmt = stmt.where(UserMapping.scim_id == value)
            else:
                raise ScimError(400, f"Filtering on {attr!r} is not supported", "invalidFilter")
        total = await self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = (
            await self.session.scalars(
                stmt.order_by(UserMapping.created_at, UserMapping.scim_id)
                .offset(start - 1)
                .limit(count)
            )
        ).all()
        return [render_user(u, self.base_url) for u in rows], total

    async def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        model = parse_user(payload)
        username = self._username(model)
        active = model.active if model.active is not None else True
        existing = await self.session.scalar(
            select(UserMapping).where(UserMapping.forgejo_username_lower == username.lower())
        )
        if existing is not None and not existing.deleted:
            raise ScimError(409, f"User {username!r} already exists", "uniqueness")

        email = _primary_email(model) or f"{username}@{self.settings.fallback_email_domain}"
        full_name = _full_name(model)
        fj = await self.forgejo.get_user(username)
        adopted = fj is not None
        revived = existing is not None
        if adopted:
            if not self.settings.is_authentik_managed(fj):
                audit(
                    "user.adoption_refused",
                    outcome="skipped",
                    forgejo_username=username,
                    forgejo_source_id=fj.get("source_id"),
                    expected_source_id=self.settings.forgejo_auth_source_id,
                    reason="Forgejo user is not on the authentik authentication source",
                )
                raise ScimError(
                    409,
                    f"Forgejo user {username!r} exists but is not managed by authentik "
                    "(authentication source mismatch)",
                    "uniqueness",
                )
            if not self.settings.adopt_existing_users and not revived:
                raise ScimError(
                    409, f"Forgejo user {username!r} exists and adoption is disabled", "uniqueness"
                )

        if revived:
            # Previously deleted via SCIM: forget the old mapping (its grants were revoked).
            await self.session.delete(existing)
            await self.session.flush()

        login_name = self._login_name(model.external_id, model.user_name, username)
        if fj is None:
            fj = await self.forgejo.create_user(username, email, full_name, login_name)
            audit(
                "user.created",
                forgejo_username=username,
                forgejo_user_id=fj.get("id"),
                forgejo_source_id=fj.get("source_id"),
                email=email,
            )
        else:
            audit(
                "user.adopted",
                forgejo_username=fj.get("login", username),
                forgejo_user_id=fj.get("id"),
                forgejo_source_id=fj.get("source_id"),
                revived=revived,
            )

        login = fj.get("login") or username
        user = UserMapping(
            scim_id=str(uuid.uuid4()),
            external_id=model.external_id,
            scim_user_name=model.user_name,
            forgejo_username=login,
            forgejo_username_lower=login.lower(),
            forgejo_login_name=fj.get("login_name") or login,
            forgejo_user_id=fj.get("id"),
            adopted=adopted,
            active=active,
            attributes=_stored_attributes(model),
            offboarding_state={},
        )
        self.session.add(user)
        await self.session.flush()
        audit(
            "user.mapping_created",
            scim_user_id=user.scim_id,
            external_id=user.external_id,
            forgejo_username=user.forgejo_username,
            active=active,
        )

        if adopted:
            await self._ensure_login_name(user, login_name)
            await self._sync_profile(user, fj, email, full_name)
        if not active:
            await self.lifecycle.offboard(user, reason="provisioned inactive")
        elif revived:
            # The bridge locked this account when it was deleted; unlock it again.
            await self.lifecycle.reactivate(user)
        return render_user(user, self.base_url)

    async def _sync_profile(
        self, user: UserMapping, current: dict | None, email: str, full_name: str
    ) -> None:
        if self.settings.is_protected(user.forgejo_username):
            return
        current = current or {}
        changes: dict[str, Any] = {}
        if email and (current.get("email") or "").lower() != email.lower():
            changes["email"] = email
        if full_name and (current.get("full_name") or "") != full_name:
            changes["full_name"] = full_name
        if not changes:
            return
        await self.forgejo.edit_user(
            user.forgejo_username, login_name=user.forgejo_login_name, **changes
        )
        audit(
            "user.updated",
            scim_user_id=user.scim_id,
            forgejo_username=user.forgejo_username,
            before={k: current.get(k) for k in changes},
            after=changes,
        )

    async def replace_user(self, scim_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        user = await self._user(scim_id)
        return await self._replace_user(user, parse_user(payload, replacement=True))

    async def patch_user(self, scim_id: str, body: dict[str, Any]) -> dict[str, Any]:
        user = await self._user(scim_id)
        patched = apply_patch(user_model(user, self.base_url), ScimUser, normalize_patch(body))
        return await self._replace_user(user, patched)

    async def _replace_user(self, user: UserMapping, model: User) -> dict[str, Any]:
        username = self._username(model)
        active = model.active if model.active is not None else True

        if username.lower() != user.forgejo_username_lower:
            clash = await self.session.scalar(
                select(UserMapping).where(UserMapping.forgejo_username_lower == username.lower())
            )
            if clash is not None:
                raise ScimError(409, f"User {username!r} already exists", "uniqueness")
            if self.settings.is_protected(user.forgejo_username):
                raise ScimError(400, "Protected users cannot be renamed by SCIM", "mutability")
            old = user.forgejo_username
            await self.forgejo.rename_user(old, username)
            user.forgejo_username = username
            user.forgejo_username_lower = username.lower()
            if user.forgejo_login_name == old:
                user.forgejo_login_name = username
            grants = await self.session.scalars(
                select(ForgeGrant).where(ForgeGrant.scim_user_id == user.scim_id)
            )
            for row in grants.all():
                row.forgejo_username = username
            audit(
                "user.renamed",
                scim_user_id=user.scim_id,
                before={"username": old},
                after={"username": username},
            )

        old_model = user_model(user, self.base_url)
        user.scim_user_name = model.user_name
        if model.external_id is not None:
            user.external_id = model.external_id
        user.attributes = _stored_attributes(model)
        await self._ensure_login_name(
            user, self._login_name(user.external_id, model.user_name, user.forgejo_username)
        )

        old_email, new_email = _primary_email(old_model), _primary_email(model)
        old_name, new_name = _full_name(old_model), _full_name(model)
        if (new_email and new_email != old_email) or (new_name and new_name != old_name):
            await self._sync_profile(
                user, {"email": old_email or "", "full_name": old_name}, new_email or "", new_name
            )

        was_active = user.active
        user.active = active
        await self.session.flush()
        if was_active and not active:
            await self.lifecycle.offboard(user, reason="active set to false")
        elif not was_active and active:
            await self.lifecycle.reactivate(user)
        elif not active and not offboarding_complete(user):
            await self.lifecycle.offboard(user, reason="retry on update")
        return render_user(user, self.base_url)

    async def delete_user(self, scim_id: str) -> None:
        user = await self._user(scim_id)
        user.active = False
        await self.lifecycle.offboard(user, reason="SCIM delete")
        memberships = await self.session.scalars(
            select(GroupMembership).where(GroupMembership.scim_user_id == scim_id)
        )
        for m in memberships.all():
            audit(
                "group.member_removed",
                scim_group_id=m.scim_group_id,
                scim_user_id=scim_id,
                reason="user deleted",
            )
            await self.session.delete(m)
        user.deleted = True
        await self.session.flush()
        audit("user.mapping_deleted", scim_user_id=scim_id, forgejo_username=user.forgejo_username)

    # ==================================================================== groups ========

    async def _group(self, scim_id: str) -> GroupMapping:
        group = await self.session.get(GroupMapping, scim_id)
        if group is None:
            raise ScimError(404, f"Group {scim_id} not found")
        return group

    async def _members(self, group_id: str) -> list[tuple[str, str]]:
        rows = (
            await self.session.execute(
                select(UserMapping.scim_id, UserMapping.scim_user_name)
                .join(GroupMembership, GroupMembership.scim_user_id == UserMapping.scim_id)
                .where(GroupMembership.scim_group_id == group_id)
                .order_by(UserMapping.scim_user_name)
            )
        ).all()
        return [(r[0], r[1]) for r in rows]

    async def _render_group(self, group: GroupMapping) -> dict[str, Any]:
        return render_group(group, await self._members(group.scim_id), self.base_url)

    @staticmethod
    def _member_ids(model: Group) -> list[str]:
        return [str(m.value) for m in (model.members or []) if m.value]

    async def get_group(self, scim_id: str) -> dict[str, Any]:
        return await self._render_group(await self._group(scim_id))

    async def list_groups(self, flt: str | None, start: int, count: int) -> tuple[list[dict], int]:
        stmt = select(GroupMapping)
        if flt:
            attr, value = parse_eq_filter(flt, ScimGroup)
            a = attr.lower()
            if a == "displayname":
                stmt = stmt.where(GroupMapping.display_name == value)
            elif a == "externalid":
                stmt = stmt.where(GroupMapping.external_id == value)
            elif a == "id":
                stmt = stmt.where(GroupMapping.scim_id == value)
            else:
                raise ScimError(400, f"Filtering on {attr!r} is not supported", "invalidFilter")
        total = await self.session.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = (
            await self.session.scalars(
                stmt.order_by(GroupMapping.created_at, GroupMapping.scim_id)
                .offset(start - 1)
                .limit(count)
            )
        ).all()
        return [await self._render_group(g) for g in rows], total

    async def _set_members(self, group: GroupMapping, member_ids: list[str]) -> None:
        wanted = set(member_ids)
        known: set[str] = set()
        if wanted:
            known = set(
                (
                    await self.session.scalars(
                        select(UserMapping.scim_id).where(
                            UserMapping.scim_id.in_(wanted), UserMapping.deleted.is_(False)
                        )
                    )
                ).all()
            )
        for unknown in sorted(wanted - known):
            audit(
                "group.member_ignored",
                outcome="skipped",
                scim_group_id=group.scim_id,
                scim_user_id=unknown,
                reason="user not managed by bridge",
            )
        current = {
            m.scim_user_id: m
            for m in (
                await self.session.scalars(
                    select(GroupMembership).where(GroupMembership.scim_group_id == group.scim_id)
                )
            ).all()
        }
        for uid in sorted(known - current.keys()):
            self.session.add(
                GroupMembership(scim_group_id=group.scim_id, scim_user_id=uid, reconcile_state={})
            )
            audit(
                "group.member_added",
                scim_group_id=group.scim_id,
                display_name=group.display_name,
                scim_user_id=uid,
            )
        for uid in sorted(current.keys() - known):
            await self.session.delete(current[uid])
            audit(
                "group.member_removed",
                scim_group_id=group.scim_id,
                display_name=group.display_name,
                scim_user_id=uid,
            )
        await self.session.flush()

    def _audit_targets(self, group: GroupMapping, before: list[dict], after: list[dict]) -> None:
        def key(t: dict) -> tuple:
            return tuple(sorted(t.items()))

        b, a = {key(t): t for t in before}, {key(t): t for t in after}
        for k in a.keys() - b.keys():
            audit(
                "group.forge_target_added",
                scim_group_id=group.scim_id,
                display_name=group.display_name,
                target=a[k],
            )
        for k in b.keys() - a.keys():
            audit(
                "group.forge_target_removed",
                scim_group_id=group.scim_id,
                display_name=group.display_name,
                target=b[k],
            )

    async def _reconcile(self, group: GroupMapping) -> None:
        errors = await self.grants.reconcile_group(group)
        if errors:
            audit(
                "group.reconcile_incomplete",
                outcome="failure",
                scim_group_id=group.scim_id,
                errors=errors,
            )

    async def create_group(self, payload: dict[str, Any]) -> dict[str, Any]:
        model, targets = parse_group(payload, self.settings.default_repo_permission)
        if not model.display_name:
            raise ScimError(400, "displayName is required", "invalidValue")
        group = GroupMapping(
            scim_id=str(uuid.uuid4()),
            external_id=model.external_id,
            display_name=model.display_name,
            forge_targets=targets,
        )
        self.session.add(group)
        await self.session.flush()
        audit(
            "group.created",
            scim_group_id=group.scim_id,
            display_name=group.display_name,
            forge_targets=targets,
        )
        self._audit_targets(group, [], targets)
        await self._set_members(group, self._member_ids(model))
        await self._reconcile(group)
        return await self._render_group(group)

    async def replace_group(self, scim_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        group = await self._group(scim_id)
        model, targets = parse_group(
            payload, self.settings.default_repo_permission, replacement=True
        )
        return await self._replace_group(group, model, targets)

    async def patch_group(self, scim_id: str, body: dict[str, Any]) -> dict[str, Any]:
        group = await self._group(scim_id)
        current = group_model(group, await self._members(scim_id), self.base_url)
        ops = normalize_patch(body, self.settings.default_repo_permission)
        patched = apply_patch(current, ScimGroup, ops)
        ext = patched[ForgeGroupExtension]
        raw = [
            t.model_dump(exclude_none=True, include={"team", "repo", "permission"})
            for t in ((ext.forge if ext else None) or [])
        ]
        try:
            targets = [
                t.to_dict() for t in parse_forge_targets(raw, self.settings.default_repo_permission)
            ]
        except ForgeTargetError as e:
            raise ScimError(400, str(e), "invalidValue") from e
        return await self._replace_group(group, patched, targets)

    async def _replace_group(
        self, group: GroupMapping, model: Group, targets: list[dict]
    ) -> dict[str, Any]:
        if not model.display_name:
            raise ScimError(400, "displayName is required", "invalidValue")
        before = {
            "display_name": group.display_name,
            "forge_targets": list(group.forge_targets or []),
        }
        group.display_name = model.display_name
        if model.external_id is not None:
            group.external_id = model.external_id
        self._audit_targets(group, before["forge_targets"], targets)
        group.forge_targets = targets
        after = {"display_name": group.display_name, "forge_targets": targets}
        if before != after:
            audit("group.updated", scim_group_id=group.scim_id, before=before, after=after)
        await self._set_members(group, self._member_ids(model))
        await self._reconcile(group)
        return await self._render_group(group)

    async def delete_group(self, scim_id: str) -> None:
        group = await self._group(scim_id)
        errors = await self.grants.revoke_group(scim_id, reason="group deleted")
        if errors:
            group.needs_reconcile = True
            raise ScimError(
                502,
                "Failed to revoke some Forgejo access; retry the delete: " + "; ".join(errors),
            )
        await self.session.delete(group)
        await self.session.flush()
        audit("group.deleted", scim_group_id=scim_id, display_name=group.display_name)

    # ================================================================ retry loop ========

    async def retry_pending(self) -> dict[str, int]:
        """Resume incomplete offboarding and failed group reconciliations."""
        stats = {"users": 0, "groups": 0}
        users = await self.session.scalars(select(UserMapping).where(UserMapping.active.is_(False)))
        for user in users.all():
            if not offboarding_complete(user) and retryable(user, self.settings.max_step_attempts):
                await self.lifecycle.offboard(user, reason="retry loop")
                stats["users"] += 1
        groups = await self.session.scalars(
            select(GroupMapping).where(
                GroupMapping.needs_reconcile.is_(True),
                GroupMapping.reconcile_attempts < self.settings.max_step_attempts,
            )
        )
        for group in groups.all():
            await self._reconcile(group)
            stats["groups"] += 1
        return stats
