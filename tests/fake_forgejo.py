# SPDX-License-Identifier: GPL-3.0-or-later
"""In-memory Forgejo ``/api/v1`` used as an httpx transport in tests.

Implements only the endpoints the bridge uses, with Forgejo's status-code semantics.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class FakeForgejo:
    users: dict[str, dict[str, Any]] = field(default_factory=dict)  # lower name -> user
    teams: dict[int, dict[str, Any]] = field(default_factory=dict)  # id -> {org, name, members}
    repos: dict[str, dict[str, str]] = field(default_factory=dict)  # "o/r" -> {user: perm}
    keys: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    tokens: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    calls: list[tuple[str, str]] = field(default_factory=list)
    fail: list[tuple[str, str]] = field(default_factory=list)  # (METHOD, path regex) -> 500
    _next_id: int = 100

    # ---- fixtures helpers --------------------------------------------------------------

    def add_user(self, login: str, source_id: int = 0, **extra: Any) -> dict[str, Any]:
        self._next_id += 1
        user = {
            "id": self._next_id,
            "login": login,
            "login_name": extra.pop("login_name", login if source_id else ""),
            "source_id": source_id,
            "email": extra.pop("email", f"{login}@example.com"),
            "full_name": extra.pop("full_name", ""),
            "active": True,
            "prohibit_login": False,
            "is_admin": False,
            "restricted": False,
            "visibility": "public",
            **extra,
        }
        self.users[login.lower()] = user
        return user

    def add_team(self, org: str, name: str, members: set[str] | None = None) -> int:
        self._next_id += 1
        self.teams[self._next_id] = {
            "id": self._next_id,
            "org": org.lower(),
            "name": name,
            "members": {m.lower() for m in (members or set())},
        }
        return self._next_id

    def add_repo(self, full: str, collaborators: dict[str, str] | None = None) -> None:
        self.repos[full.lower()] = {k.lower(): v for k, v in (collaborators or {}).items()}

    def team(self, org: str, name: str) -> dict[str, Any]:
        return next(
            t
            for t in self.teams.values()
            if t["org"] == org.lower() and t["name"].lower() == name.lower()
        )

    def mutations(self) -> list[tuple[str, str]]:
        return [c for c in self.calls if c[0] != "GET"]

    # ---- transport ---------------------------------------------------------------------

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        method = request.method
        path = request.url.path.removeprefix("/api/v1")
        self.calls.append((method, path))
        for m, pattern in self.fail:
            if m == method and re.search(pattern, path):
                return httpx.Response(500, json={"message": "injected failure"})
        body = json.loads(request.content) if request.content else {}
        params = dict(request.url.params)
        for pattern, verb, fn in self._routes():
            if verb != method:
                continue
            match = re.fullmatch(pattern, path)
            if match:
                return fn(*match.groups(), body=body, params=params)
        return _err(404, f"no route {method} {path}")

    def _routes(self):
        return [
            (r"/users/([^/]+)", "GET", self._get_user),
            (r"/admin/users", "POST", self._create_user),
            (r"/admin/users/([^/]+)", "PATCH", self._edit_user),
            (r"/admin/users/([^/]+)/rename", "POST", self._rename_user),
            (r"/orgs/([^/]+)/teams", "GET", self._list_teams),
            (r"/teams/(\d+)/members/([^/]+)", "GET", self._get_member),
            (r"/teams/(\d+)/members/([^/]+)", "PUT", self._add_member),
            (r"/teams/(\d+)/members/([^/]+)", "DELETE", self._del_member),
            (r"/repos/([^/]+)/([^/]+)/collaborators/([^/]+)", "GET", self._check_collab),
            (r"/repos/([^/]+)/([^/]+)/collaborators/([^/]+)/permission", "GET", self._collab_perm),
            (r"/repos/([^/]+)/([^/]+)/collaborators/([^/]+)", "PUT", self._add_collab),
            (r"/repos/([^/]+)/([^/]+)/collaborators/([^/]+)", "DELETE", self._del_collab),
            (r"/users/([^/]+)/keys", "GET", self._list_keys),
            (r"/admin/users/([^/]+)/keys/(\d+)", "DELETE", self._del_key),
            (r"/users/([^/]+)/tokens", "GET", self._list_tokens),
            (r"/users/([^/]+)/tokens/([^/]+)", "DELETE", self._del_token),
        ]

    # ---- users -------------------------------------------------------------------------

    def _get_user(self, name: str, **_: Any) -> httpx.Response:
        user = self.users.get(name.lower())
        return httpx.Response(200, json=user) if user else _err(404, "user not found")

    def _create_user(self, body: dict, **_: Any) -> httpx.Response:
        if body["username"].lower() in self.users:
            return _err(422, "user already exists")
        user = self.add_user(
            body["username"],
            source_id=body.get("source_id", 0),
            login_name=body.get("login_name", ""),
            email=body["email"],
            full_name=body.get("full_name", ""),
        )
        return httpx.Response(201, json=user)

    def _edit_user(self, name: str, body: dict, **_: Any) -> httpx.Response:
        user = self.users.get(name.lower())
        if not user:
            return _err(404, "user not found")
        user.update(body)
        return httpx.Response(200, json=user)

    def _rename_user(self, name: str, body: dict, **_: Any) -> httpx.Response:
        user = self.users.pop(name.lower(), None)
        if not user:
            return _err(404, "user not found")
        new = body["new_username"]
        user["login"] = new
        self.users[new.lower()] = user
        for team in self.teams.values():
            if name.lower() in team["members"]:
                team["members"].discard(name.lower())
                team["members"].add(new.lower())
        for collabs in self.repos.values():
            if name.lower() in collabs:
                collabs[new.lower()] = collabs.pop(name.lower())
        return httpx.Response(204)

    # ---- teams -------------------------------------------------------------------------

    def _list_teams(self, org: str, params: dict, **_: Any) -> httpx.Response:
        teams = [
            {"id": t["id"], "name": t["name"], "permission": "write"}
            for t in self.teams.values()
            if t["org"] == org.lower()
        ]
        if not teams:
            return _err(404, "org not found")
        page, limit = int(params.get("page", 1)), int(params.get("limit", 50))
        chunk = teams[(page - 1) * limit : page * limit]
        return httpx.Response(200, json=chunk, headers={"x-total-count": str(len(teams))})

    def _get_member(self, tid: str, name: str, **_: Any) -> httpx.Response:
        team = self.teams.get(int(tid))
        if team and name.lower() in team["members"]:
            return httpx.Response(200, json=self.users[name.lower()])
        return _err(404, "not a member")

    def _add_member(self, tid: str, name: str, **_: Any) -> httpx.Response:
        if name.lower() not in self.users:
            return _err(404, "user not found")
        self.teams[int(tid)]["members"].add(name.lower())
        return httpx.Response(204)

    def _del_member(self, tid: str, name: str, **_: Any) -> httpx.Response:
        team = self.teams.get(int(tid))
        if not team:
            return _err(404, "team not found")
        team["members"].discard(name.lower())
        return httpx.Response(204)

    # ---- collaborators -----------------------------------------------------------------

    def _repo(self, owner: str, repo: str) -> dict[str, str] | None:
        return self.repos.get(f"{owner}/{repo}".lower())

    def _check_collab(self, owner: str, repo: str, name: str, **_: Any) -> httpx.Response:
        r = self._repo(owner, repo)
        if r is not None and name.lower() in r:
            return httpx.Response(204)
        return _err(404, "not a collaborator")

    def _collab_perm(self, owner: str, repo: str, name: str, **_: Any) -> httpx.Response:
        r = self._repo(owner, repo) or {}
        return httpx.Response(
            200, json={"permission": r.get(name.lower(), "none"), "role_name": "x"}
        )

    def _add_collab(self, owner: str, repo: str, name: str, body: dict, **_: Any):
        r = self._repo(owner, repo)
        if r is None or name.lower() not in self.users:
            return _err(404, "not found")
        r[name.lower()] = body.get("permission", "write")
        return httpx.Response(204)

    def _del_collab(self, owner: str, repo: str, name: str, **_: Any) -> httpx.Response:
        r = self._repo(owner, repo)
        if r is None:
            return _err(404, "repo not found")
        r.pop(name.lower(), None)
        return httpx.Response(204)

    # ---- credentials -------------------------------------------------------------------

    def _list_keys(self, name: str, **_: Any) -> httpx.Response:
        return httpx.Response(200, json=self.keys.get(name.lower(), []))

    def _del_key(self, name: str, kid: str, **_: Any) -> httpx.Response:
        keys = self.keys.get(name.lower(), [])
        self.keys[name.lower()] = [k for k in keys if k["id"] != int(kid)]
        return httpx.Response(204)

    def _list_tokens(self, name: str, params: dict, **_: Any) -> httpx.Response:
        if params.get("sudo", "").lower() != name.lower():
            return _err(403, "sudo required")
        return httpx.Response(200, json=self.tokens.get(name.lower(), []))

    def _del_token(self, name: str, tid: str, params: dict, **_: Any) -> httpx.Response:
        if params.get("sudo", "").lower() != name.lower():
            return _err(403, "sudo required")
        toks = self.tokens.get(name.lower(), [])
        self.tokens[name.lower()] = [t for t in toks if str(t["id"]) != tid]
        return httpx.Response(204)


def _err(status: int, message: str) -> httpx.Response:
    return httpx.Response(status, json={"message": message, "url": ""})
