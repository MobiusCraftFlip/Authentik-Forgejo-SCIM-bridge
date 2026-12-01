# SPDX-License-Identifier: GPL-3.0-or-later
"""Offboarding and re-activation of SCIM-managed Forgejo users.

Offboarding steps are recorded in ``user_mappings.offboarding_state`` so that a retry (from a
repeated SCIM request or the background retry loop) skips steps that already completed.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .audit import audit
from .config import Settings
from .forgejo import ForgejoClient, ForgejoError
from .grants import GrantEngine
from .models import GroupMapping, GroupMembership, UserMapping

STEPS = ("lockout", "access", "ssh_keys", "tokens")
DONE = ("done", "skipped")


def offboarding_complete(user: UserMapping) -> bool:
    state = user.offboarding_state or {}
    return all(state.get(s, {}).get("status") in DONE for s in STEPS)


def retryable(user: UserMapping, max_attempts: int) -> bool:
    state = user.offboarding_state or {}
    return any(
        state.get(s, {}).get("status") not in DONE
        and state.get(s, {}).get("attempts", 0) < max_attempts
        for s in STEPS
    )


class Lifecycle:
    def __init__(
        self, session: AsyncSession, forgejo: ForgejoClient, settings: Settings, grants: GrantEngine
    ):
        self.session = session
        self.forgejo = forgejo
        self.settings = settings
        self.grants = grants

    def _ctx(self, user: UserMapping) -> dict[str, Any]:
        return {"scim_user_id": user.scim_id, "forgejo_username": user.forgejo_username}

    async def still_managed(self, user: UserMapping, action: str) -> bool:
        """Re-check that the Forgejo account still belongs to the authentik auth source.

        Only checked when ``FORGEJO_AUTH_SOURCE_ID`` is configured. An account that was moved
        to another source (or deleted) by an admin is left alone.
        """
        if self.settings.forgejo_auth_source_id is None:
            return True
        fj = await self.forgejo.get_user(user.forgejo_username)
        if self.settings.is_authentik_managed(fj):
            return True
        audit(
            "user.unmanaged_skip",
            outcome="skipped",
            action=action,
            forgejo_source_id=(fj or {}).get("source_id"),
            expected_source_id=self.settings.forgejo_auth_source_id,
            reason="Forgejo user missing" if fj is None else "authentication source changed",
            **self._ctx(user),
        )
        return False

    async def offboard(self, user: UserMapping, reason: str) -> bool:
        """Run (or resume) offboarding. Returns ``True`` when every step has completed."""
        if self.settings.is_protected(user.forgejo_username):
            audit(
                "user.protected_skip",
                outcome="skipped",
                action="offboard",
                reason=reason,
                **self._ctx(user),
            )
            return True
        if offboarding_complete(user):
            return True
        try:
            managed = await self.still_managed(user, "offboard")
        except ForgejoError as e:
            audit(
                "user.offboarding_step_failed",
                outcome="failure",
                step="source_check",
                error=str(e),
                **self._ctx(user),
            )
            return False
        if not managed:
            user.offboarding_state = {
                s: {"status": "skipped", "at": _now(), "reason": "unmanaged"} for s in STEPS
            }
            await self.session.flush()
            return True

        steps: dict[str, Callable[[UserMapping], Awaitable[dict[str, Any]]]] = {
            "lockout": self._lockout,
            "access": self._remove_access,
            "ssh_keys": self._revoke_keys,
            "tokens": self._revoke_tokens,
        }
        state = dict(user.offboarding_state or {})
        for name in STEPS:
            prev = state.get(name, {})
            if prev.get("status") in DONE:
                continue
            attempts = prev.get("attempts", 0) + 1
            if attempts > 1:
                audit(
                    "user.offboarding_step_retry",
                    step=name,
                    attempt=attempts,
                    reason=reason,
                    **self._ctx(user),
                )
            try:
                detail = await steps[name](user)
                state[name] = {"status": "done", "at": _now(), "attempts": attempts, **detail}
            except ForgejoError as e:
                state[name] = {
                    "status": "failed",
                    "at": _now(),
                    "attempts": attempts,
                    "error": str(e),
                }
                audit(
                    "user.offboarding_step_failed",
                    outcome="failure",
                    step=name,
                    attempt=attempts,
                    error=str(e),
                    reason=reason,
                    **self._ctx(user),
                )
            user.offboarding_state = dict(state)  # new object so SQLAlchemy sees the change
            await self.session.flush()

        complete = offboarding_complete(user)
        audit(
            "user.offboarded" if complete else "user.offboarding_incomplete",
            outcome="success" if complete else "failure",
            reason=reason,
            steps={k: v.get("status") for k, v in state.items()},
            **self._ctx(user),
        )
        return complete

    async def _lockout(self, user: UserMapping) -> dict[str, Any]:
        await self.forgejo.edit_user(
            user.forgejo_username,
            login_name=user.forgejo_login_name,
            prohibit_login=True,
            active=False,
        )
        audit(
            "user.locked",
            before={"prohibit_login": False, "active": True},
            after={"prohibit_login": True, "active": False},
            **self._ctx(user),
        )
        return {}

    async def _remove_access(self, user: UserMapping) -> dict[str, Any]:
        errors = await self.grants.revoke_user(user.scim_id, reason="offboarding")
        if errors:
            raise ForgejoError(0, "; ".join(errors)[:1000], "remove_access")
        return {}

    async def _revoke_keys(self, user: UserMapping) -> dict[str, Any]:
        if not self.settings.revoke_ssh_keys:
            return {"status": "skipped"}
        keys = await self.forgejo.list_user_keys(user.forgejo_username)
        for key in keys:
            await self.forgejo.delete_user_key(user.forgejo_username, int(key["id"]))
            audit(
                "forgejo.ssh_key_revoked",
                key_id=key["id"],
                key_title=key.get("title"),
                fingerprint=key.get("fingerprint"),
                **self._ctx(user),
            )
        return {"revoked": len(keys)}

    async def _revoke_tokens(self, user: UserMapping) -> dict[str, Any]:
        if not self.settings.revoke_access_tokens:
            return {"status": "skipped"}
        tokens = await self.forgejo.list_user_tokens(user.forgejo_username)
        for token in tokens:
            await self.forgejo.delete_user_token(user.forgejo_username, int(token["id"]))
            audit(
                "forgejo.access_token_revoked",
                token_id=token["id"],
                token_name=token.get("name"),
                **self._ctx(user),
            )
        return {"revoked": len(tokens)}

    async def reactivate(self, user: UserMapping) -> list[str]:
        """Unlock the user and re-apply current group access. Revoked credentials stay revoked."""
        if self.settings.is_protected(user.forgejo_username):
            audit("user.protected_skip", outcome="skipped", action="reactivate", **self._ctx(user))
            user.offboarding_state = {}
            return []
        if not await self.still_managed(user, "reactivate"):
            return []
        await self.forgejo.edit_user(
            user.forgejo_username,
            login_name=user.forgejo_login_name,
            prohibit_login=False,
            active=True,
        )
        audit(
            "user.unlocked",
            before={"prohibit_login": True, "active": False},
            after={"prohibit_login": False, "active": True},
            **self._ctx(user),
        )
        user.offboarding_state = {}
        await self.session.flush()
        return await self.reconcile_user_groups(user)

    async def reconcile_user_groups(self, user: UserMapping) -> list[str]:
        groups = (
            await self.session.scalars(
                select(GroupMapping)
                .join(GroupMembership, GroupMembership.scim_group_id == GroupMapping.scim_id)
                .where(GroupMembership.scim_user_id == user.scim_id)
            )
        ).all()
        errors: list[str] = []
        for group in groups:
            errors += await self.grants.reconcile_group(group)
        return errors


def _now() -> str:
    return datetime.now(UTC).isoformat()
