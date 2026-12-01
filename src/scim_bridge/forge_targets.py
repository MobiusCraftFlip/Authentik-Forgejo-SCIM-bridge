# SPDX-License-Identifier: GPL-3.0-or-later
"""Parsing of the authentik group ``forge`` attribute.

Accepted shapes (object, list of objects, or a JSON string of either)::

    {"team": "<org>/<team>"}
    {"repo": "<owner>/<repo>", "permission": "read" | "write" | "admin"}
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal

FORGE_EXT_URN = "urn:ietf:params:scim:schemas:extension:forge:2.0:Group"
PERMISSIONS = ("read", "write", "admin")
_RANK = {p: i for i, p in enumerate(PERMISSIONS)}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ForgeTargetError(ValueError):
    pass


@dataclass(frozen=True)
class ForgeTarget:
    kind: Literal["team", "repo"]
    key: str  # lower-cased "<org>/<team>" or "<owner>/<repo>"
    permission: str | None = None  # repo targets only

    def to_dict(self) -> dict[str, str]:
        if self.kind == "team":
            return {"team": self.key}
        return {"repo": self.key, "permission": self.permission or "write"}

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> ForgeTarget:
        if "team" in d:
            return cls("team", d["team"])
        return cls("repo", d["repo"], d.get("permission", "write"))


def max_permission(perms: list[str | None]) -> str | None:
    valid = [p for p in perms if p]
    return max(valid, key=lambda p: _RANK[p]) if valid else None


def _split_path(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ForgeTargetError(f"forge {field} must be a string like 'owner/name'")
    parts = value.strip().split("/")
    if len(parts) != 2 or not all(_SLUG.match(p) for p in parts):
        raise ForgeTargetError(f"forge {field} {value!r} must look like 'owner/name'")
    return "/".join(parts).lower()


def parse_forge_targets(raw: Any, default_permission: str = "write") -> list[ForgeTarget]:
    if raw is None or raw == "" or raw == [] or raw == {}:
        return []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ForgeTargetError(f"forge is not valid JSON: {e}") from e
        return parse_forge_targets(raw, default_permission)
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise ForgeTargetError("forge must be an object or a list of objects")

    teams: dict[str, ForgeTarget] = {}
    repos: dict[str, ForgeTarget] = {}
    for item in raw:
        if not isinstance(item, dict):
            raise ForgeTargetError("each forge entry must be an object")
        has_team, has_repo = "team" in item, "repo" in item
        if has_team == has_repo:
            raise ForgeTargetError("each forge entry needs exactly one of 'team' or 'repo'")
        if has_team:
            key = _split_path(item["team"], "team")
            teams[key] = ForgeTarget("team", key)
        else:
            key = _split_path(item["repo"], "repo")
            perm = str(item.get("permission") or default_permission).lower()
            if perm not in PERMISSIONS:
                raise ForgeTargetError(
                    f"forge permission {perm!r} must be one of {', '.join(PERMISSIONS)}"
                )
            existing = repos.get(key)
            perm = max_permission([perm, existing.permission if existing else None]) or perm
            repos[key] = ForgeTarget("repo", key, perm)
    return [*teams.values(), *repos.values()]


def extract_forge_raw(payload: dict[str, Any]) -> Any:
    """Return the raw ``forge`` value from a SCIM group payload (extension wins), or ``None``."""
    for k, v in payload.items():
        if k.lower() == FORGE_EXT_URN.lower() and isinstance(v, dict):
            for ek, ev in v.items():
                if ek.lower() == "forge":
                    return ev
    for k, v in payload.items():
        if k.lower() == "forge":
            return v
    return None
