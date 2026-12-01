# SPDX-License-Identifier: GPL-3.0-or-later
"""Forgejo access via the ``pyforgejo`` SDK (generated from Forgejo's OpenAPI spec).

This module adapts the SDK to what the bridge needs: dict results, 404-tolerant deletes,
pagination, ``sudo`` for token endpoints, and one :class:`ForgejoError` type.
Verify endpoint behaviour against the target instance's ``/api/swagger``.
"""

from __future__ import annotations

import contextlib
import io
import secrets
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import httpx
from pyforgejo import AsyncPyforgejoApi
from pyforgejo.core.api_error import ApiError

from .config import Settings

T = TypeVar("T")


class ForgejoError(Exception):
    def __init__(self, status: int, message: str, operation: str = ""):
        self.status = status
        self.operation = operation
        super().__init__(f"Forgejo {operation} -> {status}: {message}".strip())


def _dump(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    return dict(obj)


class ForgejoClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self._limit = settings.forgejo_page_limit
        self._source_id = settings.forgejo_auth_source_id
        self._opts: dict[str, Any] = {"max_retries": settings.forgejo_max_retries}
        self._http = httpx.AsyncClient(
            timeout=settings.forgejo_timeout,
            verify=settings.forgejo_verify_tls,
            transport=transport,
            headers={"User-Agent": "authentik-forgejo-scim-bridge"},
        )
        # pyforgejo prints its configuration to stdout on construction; keep logs JSON-only.
        with contextlib.redirect_stdout(io.StringIO()):
            self.api = AsyncPyforgejoApi(
                base_url=f"{settings.forgejo_url}/api/v1",
                api_key=settings.forgejo_token,
                httpx_client=self._http,
                timeout=settings.forgejo_timeout,
            )

    async def aclose(self) -> None:
        await self._http.aclose()

    def _ro(self, **query: Any) -> dict[str, Any]:
        ro = dict(self._opts)
        if query:
            ro["additional_query_parameters"] = query
        return ro

    async def _call(
        self,
        operation: str,
        fn: Callable[..., Awaitable[T]],
        *args: Any,
        ok_404: bool = False,
        sudo: str | None = None,
        **kwargs: Any,
    ) -> T | None:
        try:
            ro = self._ro(sudo=sudo) if sudo else self._ro()
            return await fn(*args, request_options=ro, **kwargs)
        except ApiError as e:
            status = e.status_code or 0
            if status == 404 and ok_404:
                return None
            body = e.body
            msg = body.get("message") if isinstance(body, dict) else body
            raise ForgejoError(status, str(msg or "")[:500], operation) from e
        except httpx.HTTPError as e:
            raise ForgejoError(0, f"transport error: {e}", operation) from e

    async def _paginate(
        self,
        operation: str,
        fn: Callable[..., Awaitable[list[Any]]],
        *args: Any,
        sudo: str | None = None,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            batch = (
                await self._call(operation, fn, *args, page=page, limit=self._limit, sudo=sudo)
                or []
            )
            items.extend(_dump(b) for b in batch)
            if len(batch) < self._limit:
                return items
            page += 1

    # ---- users -------------------------------------------------------------------------

    async def get_user(self, username: str) -> dict | None:
        user = await self._call("get_user", self.api.user.get, username, ok_404=True)
        return _dump(user) if user is not None else None

    async def create_user(
        self, username: str, email: str, full_name: str | None, login_name: str | None = None
    ) -> dict:
        kwargs: dict[str, Any] = {}
        if self._source_id is not None:
            # Bind the account to the authentik auth source. With login_name == the OIDC `sub`
            # claim, Forgejo logs the user in directly instead of asking to link an account.
            kwargs = {"source_id": self._source_id, "login_name": login_name or username}
        user = await self._call(
            "create_user",
            self.api.admin.create_user,
            username=username,
            email=email,
            full_name=full_name or "",
            # Random password: the account is only usable via OIDC (or after an admin reset).
            password=secrets.token_urlsafe(32),
            must_change_password=False,
            send_notify=False,
            **kwargs,
        )
        return _dump(user)

    async def edit_user(self, username: str, login_name: str | None = None, **fields: Any) -> dict:
        if self._source_id is not None:
            # Older EditUserOption schemas require source_id/login_name; send the managed values.
            fields.setdefault("source_id", self._source_id)
            fields.setdefault("login_name", login_name or username)
        user = await self._call("edit_user", self.api.admin.edit_user, username, **fields)
        return _dump(user)

    async def rename_user(self, username: str, new_username: str) -> None:
        await self._call(
            "rename_user", self.api.admin.rename_user, username, new_username=new_username
        )

    # ---- teams -------------------------------------------------------------------------

    async def find_team(self, org: str, name: str) -> dict | None:
        try:
            teams = await self._paginate(
                "list_org_teams", self.api.organization.org_list_teams, org
            )
        except ForgejoError as e:
            if e.status == 404:
                return None
            raise
        return next((t for t in teams if str(t.get("name", "")).lower() == name.lower()), None)

    async def is_team_member(self, team_id: int, username: str) -> bool:
        member = await self._call(
            "get_team_member",
            self.api.organization.org_list_team_member,
            team_id,
            username,
            ok_404=True,
        )
        return member is not None

    async def add_team_member(self, team_id: int, username: str) -> None:
        await self._call(
            "add_team_member", self.api.organization.org_add_team_member, team_id, username
        )

    async def remove_team_member(self, team_id: int, username: str) -> None:
        await self._call(
            "remove_team_member",
            self.api.organization.org_remove_team_member,
            team_id,
            username,
            ok_404=True,
        )

    # ---- collaborators -----------------------------------------------------------------

    async def get_collaborator_permission(self, owner: str, repo: str, username: str) -> str | None:
        """Return the direct collaborator permission, or ``None`` if not a direct collaborator."""
        try:
            await self._call(
                "check_collaborator",
                self.api.repository.repo_check_collaborator,
                owner,
                repo,
                username,
            )
        except ForgejoError as e:
            if e.status == 404:
                return None
            raise
        perm = await self._call(
            "get_collaborator_permission",
            self.api.repository.repo_get_repo_permissions,
            owner,
            repo,
            username,
        )
        value = str(_dump(perm).get("permission") or "read").lower()
        if value == "owner":
            return "admin"
        return value if value in ("read", "write", "admin") else "read"

    async def add_collaborator(self, owner: str, repo: str, username: str, permission: str) -> None:
        await self._call(
            "add_collaborator",
            self.api.repository.repo_add_collaborator,
            owner,
            repo,
            username,
            permission=permission,
        )

    async def remove_collaborator(self, owner: str, repo: str, username: str) -> None:
        await self._call(
            "remove_collaborator",
            self.api.repository.repo_delete_collaborator,
            owner,
            repo,
            username,
            ok_404=True,
        )

    # ---- credentials -------------------------------------------------------------------

    async def list_user_keys(self, username: str) -> list[dict]:
        return await self._paginate("list_user_keys", self.api.user.list_keys, username)

    async def delete_user_key(self, username: str, key_id: int) -> None:
        await self._call(
            "delete_user_key", self.api.admin.delete_user_public_key, username, key_id, ok_404=True
        )

    async def list_user_tokens(self, username: str) -> list[dict]:
        return await self._paginate(
            "list_user_tokens", self.api.user.get_tokens, username, sudo=username
        )

    async def delete_user_token(self, username: str, token_id: int) -> None:
        await self._call(
            "delete_user_token",
            self.api.user.delete_access_token,
            username,
            str(token_id),
            ok_404=True,
            sudo=username,
        )
