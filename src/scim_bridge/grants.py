# SPDX-License-Identifier: GPL-3.0-or-later
"""Forge grant ledger: applies and removes Forgejo access on behalf of SCIM groups.

Invariants:

* Every team membership / collaborator grant the bridge makes is recorded in ``forge_grants``.
* Access that existed before the bridge first touched it is flagged ``preexisting`` and is never
  removed; a pre-existing collaborator's original permission is restored instead.
* When several groups grant the same target to one user, access stays until the last grant goes,
  and repository permission equals the highest remaining grant.
* Protected users never lose access through the bridge.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import audit
from .config import Settings
from .forge_targets import ForgeTarget, max_permission
from .forgejo import ForgejoClient, ForgejoError
from .models import ForgeGrant, GroupMapping, GroupMembership, UserMapping


class GrantEngine:
    def __init__(self, session: AsyncSession, forgejo: ForgejoClient, settings: Settings):
        self.session = session
        self.forgejo = forgejo
        self.settings = settings
        self._team_ids: dict[str, int] = {}

    # ---- helpers -----------------------------------------------------------------------

    async def resolve_team(self, key: str) -> int:
        if key not in self._team_ids:
            org, name = key.split("/", 1)
            team = await self.forgejo.find_team(org, name)
            if team is None:
                raise ForgejoError(404, f"team {key} not found", f"find_team {org}")
            self._team_ids[key] = int(team["id"])
        return self._team_ids[key]

    async def _rows_for(
        self, user_id: str, kind: str, target: str, exclude_id: int | None = None
    ) -> list[ForgeGrant]:
        stmt = select(ForgeGrant).where(
            ForgeGrant.scim_user_id == user_id,
            ForgeGrant.target_type == kind,
            ForgeGrant.target == target,
        )
        rows = list((await self.session.scalars(stmt)).all())
        return [r for r in rows if r.id != exclude_id]

    # ---- grant / update / revoke -------------------------------------------------------

    async def grant(self, group_id: str, user: UserMapping, target: ForgeTarget) -> ForgeGrant:
        username = user.forgejo_username
        others = await self._rows_for(user.scim_id, target.kind, target.key)
        ctx = dict(
            scim_group_id=group_id,
            scim_user_id=user.scim_id,
            forgejo_username=username,
        )
        row = ForgeGrant(
            scim_group_id=group_id,
            scim_user_id=user.scim_id,
            forgejo_username=username,
            target_type=target.kind,
            target=target.key,
            permission=target.permission,
        )
        if target.kind == "team":
            team_id = await self.resolve_team(target.key)
            if others:
                preexisting = any(o.preexisting for o in others)
            else:
                preexisting = await self.forgejo.is_team_member(team_id, username)
            if not others and not preexisting:
                await self.forgejo.add_team_member(team_id, username)
                audit("forgejo.team_member_added", team=target.key, team_id=team_id, **ctx)
            else:
                audit(
                    "forgejo.team_member_tracked",
                    outcome="skipped",
                    team=target.key,
                    team_id=team_id,
                    preexisting=preexisting,
                    reason="already a member",
                    **ctx,
                )
            row.forgejo_team_id = team_id
            row.preexisting = preexisting
        else:
            owner, repo = target.key.split("/", 1)
            if others:
                preexisting = any(o.preexisting for o in others)
                previous = next(
                    (o.previous_permission for o in others if o.previous_permission), None
                )
            else:
                previous = await self.forgejo.get_collaborator_permission(owner, repo, username)
                preexisting = previous is not None
            before = max_permission([o.permission for o in others] + [previous])
            after = max_permission([o.permission for o in others] + [previous, target.permission])
            if after != before:
                await self.forgejo.add_collaborator(owner, repo, username, after or "write")
                audit(
                    "forgejo.collaborator_granted",
                    repo=target.key,
                    permission=after,
                    before={"permission": before},
                    after={"permission": after},
                    **ctx,
                )
            else:
                audit(
                    "forgejo.collaborator_tracked",
                    outcome="skipped",
                    repo=target.key,
                    permission=target.permission,
                    effective_permission=before,
                    preexisting=preexisting,
                    **ctx,
                )
            row.preexisting = preexisting
            row.previous_permission = previous
        self.session.add(row)
        await self.session.flush()
        return row

    async def update_permission(self, row: ForgeGrant, permission: str) -> None:
        owner, repo = row.target.split("/", 1)
        others = await self._rows_for(row.scim_user_id, "repo", row.target, exclude_id=row.id)
        base = [o.permission for o in others] + [row.previous_permission]
        before = max_permission(base + [row.permission])
        after = max_permission(base + [permission])
        if after != before:
            if (
                self.settings.is_protected(row.forgejo_username)
                and before
                and after
                and (max_permission([before, after]) == before)
            ):
                audit(
                    "forgejo.collaborator_downgrade_skipped",
                    outcome="skipped",
                    reason="protected user",
                    repo=row.target,
                    forgejo_username=row.forgejo_username,
                    scim_group_id=row.scim_group_id,
                )
            else:
                await self.forgejo.add_collaborator(
                    owner, repo, row.forgejo_username, after or "write"
                )
                audit(
                    "forgejo.collaborator_updated",
                    repo=row.target,
                    forgejo_username=row.forgejo_username,
                    scim_user_id=row.scim_user_id,
                    scim_group_id=row.scim_group_id,
                    before={"permission": before},
                    after={"permission": after},
                )
        row.permission = permission
        await self.session.flush()

    async def revoke(self, row: ForgeGrant, reason: str) -> None:
        username = row.forgejo_username
        ctx = dict(
            scim_group_id=row.scim_group_id,
            scim_user_id=row.scim_user_id,
            forgejo_username=username,
            reason=reason,
        )
        others = await self._rows_for(
            row.scim_user_id, row.target_type, row.target, exclude_id=row.id
        )

        if self.settings.is_protected(username):
            audit(
                "user.protected_skip",
                outcome="skipped",
                action="access_removal",
                target_type=row.target_type,
                target=row.target,
                **ctx,
            )
        elif row.target_type == "team":
            if others or row.preexisting:
                audit(
                    "forgejo.team_member_retained",
                    outcome="skipped",
                    team=row.target,
                    retained_because="preexisting"
                    if row.preexisting
                    else "granted by another group",
                    **ctx,
                )
            else:
                team_id = row.forgejo_team_id or await self.resolve_team(row.target)
                await self.forgejo.remove_team_member(team_id, username)
                audit("forgejo.team_member_removed", team=row.target, team_id=team_id, **ctx)
        else:
            owner, repo = row.target.split("/", 1)
            before = max_permission(
                [o.permission for o in others] + [row.permission, row.previous_permission]
            )
            if others:
                after = max_permission([o.permission for o in others] + [row.previous_permission])
            elif row.preexisting:
                after = row.previous_permission
            else:
                after = None
            if after is None:
                await self.forgejo.remove_collaborator(owner, repo, username)
                audit(
                    "forgejo.collaborator_revoked",
                    repo=row.target,
                    before={"permission": before},
                    after={"permission": None},
                    **ctx,
                )
            elif after != before:
                await self.forgejo.add_collaborator(owner, repo, username, after or "read")
                audit(
                    "forgejo.collaborator_restored"
                    if not others
                    else "forgejo.collaborator_updated",
                    repo=row.target,
                    before={"permission": before},
                    after={"permission": after},
                    **ctx,
                )
            else:
                audit(
                    "forgejo.collaborator_retained",
                    outcome="skipped",
                    repo=row.target,
                    permission=after,
                    **ctx,
                )
        await self.session.delete(row)
        await self.session.flush()

    # ---- reconciliation ----------------------------------------------------------------

    async def reconcile_group(self, group: GroupMapping) -> list[str]:
        """Bring ``forge_grants`` for ``group`` in line with its members × targets.

        Returns a list of error strings (empty on success). Errors are also audited and recorded
        on the group (``needs_reconcile``) for the retry loop.
        """
        targets = [ForgeTarget.from_dict(t) for t in group.forge_targets or []]
        memberships = list(
            (
                await self.session.scalars(
                    select(GroupMembership).where(GroupMembership.scim_group_id == group.scim_id)
                )
            ).all()
        )
        user_ids = [m.scim_user_id for m in memberships]
        users = (
            {
                u.scim_id: u
                for u in (
                    await self.session.scalars(
                        select(UserMapping).where(UserMapping.scim_id.in_(user_ids))
                    )
                ).all()
            }
            if user_ids
            else {}
        )

        desired: dict[tuple[str, str, str], ForgeTarget] = {}
        for uid, user in users.items():
            if not user.active or user.deleted:
                continue
            for t in targets:
                desired[(uid, t.kind, t.key)] = t

        current = list(
            (
                await self.session.scalars(
                    select(ForgeGrant).where(ForgeGrant.scim_group_id == group.scim_id)
                )
            ).all()
        )
        errors: dict[str, list[str]] = {}

        def _fail(uid: str, action: str, target: str, exc: Exception) -> None:
            msg = f"{action} {target}: {exc}"
            errors.setdefault(uid, []).append(msg)
            audit(
                "group.reconcile_step_failed",
                outcome="failure",
                scim_group_id=group.scim_id,
                display_name=group.display_name,
                scim_user_id=uid,
                action=action,
                target=target,
                error=str(exc),
            )

        current_keys = set()
        for row in current:
            key = (row.scim_user_id, row.target_type, row.target)
            current_keys.add(key)
            want = desired.get(key)
            try:
                if want is None:
                    await self.revoke(row, reason="no longer desired by group")
                elif row.target_type == "repo" and row.permission != want.permission:
                    await self.update_permission(row, want.permission or "write")
            except ForgejoError as e:
                _fail(row.scim_user_id, "revoke" if want is None else "update", row.target, e)

        for key, target in desired.items():
            if key in current_keys:
                continue
            try:
                await self.grant(group.scim_id, users[key[0]], target)
            except ForgejoError as e:
                _fail(key[0], "grant", target.key, e)

        now = datetime.now(UTC).isoformat()
        for m in memberships:
            m.reconcile_state = (
                {"status": "error", "at": now, "errors": errors[m.scim_user_id]}
                if m.scim_user_id in errors
                else {"status": "ok", "at": now}
            )
        group.needs_reconcile = bool(errors)
        group.reconcile_attempts = (group.reconcile_attempts or 0) + 1 if errors else 0
        await self.session.flush()
        return [e for errs in errors.values() for e in errs]

    async def revoke_group(self, group_id: str, reason: str) -> list[str]:
        rows = list(
            (
                await self.session.scalars(
                    select(ForgeGrant).where(ForgeGrant.scim_group_id == group_id)
                )
            ).all()
        )
        return await self._revoke_rows(rows, reason)

    async def revoke_user(self, user_id: str, reason: str) -> list[str]:
        rows = list(
            (
                await self.session.scalars(
                    select(ForgeGrant).where(ForgeGrant.scim_user_id == user_id)
                )
            ).all()
        )
        return await self._revoke_rows(rows, reason)

    async def _revoke_rows(self, rows: list[ForgeGrant], reason: str) -> list[str]:
        errors = []
        for row in rows:
            try:
                await self.revoke(row, reason=reason)
            except ForgejoError as e:
                errors.append(f"revoke {row.target_type} {row.target}: {e}")
                audit(
                    "forgejo.revoke_failed",
                    outcome="failure",
                    scim_group_id=row.scim_group_id,
                    scim_user_id=row.scim_user_id,
                    forgejo_username=row.forgejo_username,
                    target_type=row.target_type,
                    target=row.target,
                    error=str(e),
                )
        return errors
