# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixtures and helpers for the end-to-end suite (runs inside the compose network)."""

from __future__ import annotations

import os
import re
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import psycopg
import pytest

AUTHENTIK_URL = os.environ["AUTHENTIK_URL"]
FORGEJO_URL = os.environ["FORGEJO_URL"]
BRIDGE_URL = os.environ["BRIDGE_URL"]
AUTH_SOURCE_ID = int(os.environ["FORGEJO_AUTH_SOURCE_ID"])
SYNC_TIMEOUT = float(os.environ.get("E2E_SYNC_TIMEOUT", "90"))

ORG = "acme"
TEAM = "developers"
REPO = "api"
SSH_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJD/8aNN62chgiDg5TsDddCymkKCxp56SDI9WTtAeiyA e2e"


def wait_for(check: Callable[[], Any], what: str, timeout: float = SYNC_TIMEOUT) -> Any:
    """Poll ``check`` until it returns something truthy (authentik syncs asynchronously)."""
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            last = check()
        except (httpx.HTTPError, AssertionError) as e:
            last = e
        else:
            if last:
                return last
        time.sleep(1)
    raise AssertionError(f"timed out after {timeout:.0f}s waiting for {what} (last: {last!r})")


def unique(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4().hex[:6]}"


# ---- authentik ---------------------------------------------------------------------------


class Authentik:
    def __init__(self) -> None:
        self.http = httpx.Client(
            base_url=f"{AUTHENTIK_URL}/api/v3",
            headers={"Authorization": f"Bearer {os.environ['AUTHENTIK_TOKEN']}"},
            timeout=30,
        )

    def _ok(self, r: httpx.Response) -> Any:
        assert r.is_success, f"{r.request.method} {r.request.url} → {r.status_code}: {r.text}"
        return r.json() if r.content else None

    def get(self, path: str, **params: Any) -> Any:
        return self._ok(self.http.get(path, params=params))

    def create_user(self, username: str, password: str) -> dict:
        user = self._ok(
            self.http.post(
                "/core/users/",
                json={
                    "username": username,
                    "name": f"{username.title()} E2E",
                    "email": f"{username}@e2e.test",
                    "is_active": True,
                    "path": "users",
                },
            )
        )
        self._ok(
            self.http.post(f"/core/users/{user['pk']}/set_password/", json={"password": password})
        )
        return user

    def set_active(self, pk: int, active: bool) -> None:
        self._ok(self.http.patch(f"/core/users/{pk}/", json={"is_active": active}))

    def create_group(self, name: str, attributes: dict, users: list[int]) -> dict:
        return self._ok(
            self.http.post(
                "/core/groups/", json={"name": name, "attributes": attributes, "users": users}
            )
        )

    def set_group_attributes(self, group_pk: str, attributes: dict) -> None:
        self._ok(self.http.patch(f"/core/groups/{group_pk}/", json={"attributes": attributes}))

    def delete_group(self, group_pk: str) -> None:
        self._ok(self.http.delete(f"/core/groups/{group_pk}/"))


# ---- forgejo -----------------------------------------------------------------------------


class Forgejo:
    def __init__(self) -> None:
        self.http = httpx.Client(
            base_url=f"{FORGEJO_URL}/api/v1",
            headers={"Authorization": f"token {os.environ['FORGEJO_TOKEN']}"},
            timeout=30,
        )

    def _ok(self, r: httpx.Response) -> Any:
        assert r.is_success, f"{r.request.method} {r.request.url} → {r.status_code}: {r.text}"
        return r.json() if r.content else None

    def user(self, name: str) -> dict | None:
        r = self.http.get(f"/users/{name}")
        return None if r.status_code == 404 else self._ok(r)

    def admin_user(self, name: str) -> dict | None:
        """Admin listing includes login_name/source_id/prohibit_login for every user."""
        for u in self._ok(self.http.get("/admin/users", params={"limit": 50})):
            if u["login"].lower() == name.lower():
                return u
        return None

    def users_with_email(self, email: str) -> list[dict]:
        users = self._ok(self.http.get("/admin/users", params={"limit": 50}))
        return [u for u in users if (u.get("email") or "").lower() == email.lower()]

    def create_local_user(self, name: str) -> dict:
        return self._ok(
            self.http.post(
                "/admin/users",
                json={
                    "username": name,
                    "email": f"{name}@local.test",
                    "password": "Local-pass-1234",
                    "must_change_password": False,
                },
            )
        )

    def team_id(self, org: str, team: str) -> int:
        teams = self._ok(self.http.get(f"/orgs/{org}/teams"))
        return next(t["id"] for t in teams if t["name"].lower() == team.lower())

    def in_team(self, team_id: int, user: str) -> bool:
        r = self.http.get(f"/teams/{team_id}/members/{user}")
        if r.status_code == 404:
            return False
        self._ok(r)
        return True

    def add_team_member(self, team_id: int, user: str) -> None:
        self._ok(self.http.put(f"/teams/{team_id}/members/{user}"))

    def collaborator_permission(self, owner: str, repo: str, user: str) -> str | None:
        r = self.http.get(f"/repos/{owner}/{repo}/collaborators/{user}")
        if r.status_code == 404:
            return None
        self._ok(r)
        perm = self._ok(self.http.get(f"/repos/{owner}/{repo}/collaborators/{user}/permission"))
        return perm["permission"]

    def add_ssh_key(self, user: str) -> None:
        self._ok(self.http.post(f"/admin/users/{user}/keys", json={"title": "e2e", "key": SSH_KEY}))

    def ssh_keys(self, user: str) -> list[dict]:
        return self._ok(self.http.get(f"/users/{user}/keys"))


# ---- OIDC login through authentik's flow executor ---------------------------------------


class LoginResult:
    def __init__(self, client: httpx.Client, chain: list[str]) -> None:
        self.client = client
        self.chain = chain

    @property
    def hit_link_account(self) -> bool:
        return any("/user/link_account" in url for url in self.chain)

    def signed_in_as(self) -> str | None:
        """Username of the Forgejo web session (the API refuses session cookies)."""
        r = self.client.get(f"{FORGEJO_URL}/user/settings")
        if r.status_code != 200:
            return None
        m = re.search(r'name="name" value="([^"]+)"', r.text)
        return m.group(1) if m else None


def _follow(client: httpx.Client, url: str, chain: list[str], stop: Callable[[str], bool]) -> str:
    """Follow redirects by hand (recording each hop) until ``stop(url)`` or a non-redirect."""
    for _ in range(20):
        chain.append(url)
        if stop(url):
            return url
        r = client.get(url)
        if not r.is_redirect:
            return url
        url = urljoin(url, r.headers["location"])
    raise AssertionError(f"redirect loop: {chain}")


def oidc_login(username: str, password: str) -> LoginResult:
    """Log in to Forgejo with authentik, the way a browser would."""
    client = httpx.Client(timeout=30, follow_redirects=False)
    chain: list[str] = []

    # Forgejo → authentik /authorize → authentik's flow interface (/if/flow/<slug>/?next=...)
    url = _follow(client, f"{FORGEJO_URL}/user/oauth2/authentik", chain, lambda u: "/if/flow/" in u)
    parts = urlsplit(url)
    assert "/if/flow/" in parts.path, f"expected authentik's flow UI, got {url}"
    slug = parts.path.rstrip("/").split("/")[-1]
    executor = f"{AUTHENTIK_URL}/api/v3/flows/executor/{slug}/"
    params = {"query": parts.query}

    def call(method: str, json: dict | None = None) -> dict:
        headers = {}
        if csrf := client.cookies.get("authentik_csrf"):
            headers["X-authentik-CSRF"] = csrf
        r = client.request(method, executor, params=params, json=json, headers=headers)
        # A POST answers with redirect(s) back to GET the next challenge (two after the
        # password stage), so follow them like the browser does.
        for _ in range(5):
            if not r.is_redirect:
                break
            r = client.get(urljoin(executor, r.headers["location"]), headers=headers)
        assert r.status_code == 200, f"flow executor {method} → {r.status_code}: {r.text}"
        return r.json()

    challenge = call("GET")
    for _ in range(10):
        component = challenge.get("component")
        if component == "xak-flow-redirect":
            break
        if component == "ak-stage-identification":
            body: dict[str, Any] = {"component": component, "uid_field": username}
            if challenge.get("password_fields"):
                body["password"] = password
        elif component == "ak-stage-password":
            body = {"component": component, "password": password}
        elif component == "ak-stage-consent":
            body = {"component": component, "token": challenge.get("token", "")}
        else:
            raise AssertionError(f"unexpected authentik flow stage: {challenge}")
        challenge = call("POST", body)
    else:
        raise AssertionError(f"authentik flow did not finish: {challenge}")

    # authentik /authorize → Forgejo callback → wherever Forgejo sends the user.
    _follow(client, urljoin(AUTHENTIK_URL, challenge["to"]), chain, lambda u: False)
    return LoginResult(client, chain)


# ---- fixtures ----------------------------------------------------------------------------


@pytest.fixture(scope="session")
def ak() -> Authentik:
    return Authentik()


@pytest.fixture(scope="session")
def fj() -> Forgejo:
    return Forgejo()


@pytest.fixture(scope="session")
def bridge_db() -> Iterator[psycopg.Connection]:
    with psycopg.connect(os.environ["BRIDGE_DATABASE_URL"], autocommit=True) as conn:
        yield conn


@pytest.fixture(scope="session")
def forge(fj: Forgejo) -> dict[str, Any]:
    """Org, team and repo the tests grant access to, plus a pre-existing local team member."""
    fj._ok(fj.http.post("/orgs", json={"username": ORG, "visibility": "private"}))
    fj._ok(
        fj.http.post(
            f"/orgs/{ORG}/teams",
            json={
                "name": TEAM,
                "permission": "write",
                "units": ["repo.code", "repo.issues", "repo.pulls"],
                "includes_all_repositories": False,
            },
        )
    )
    fj._ok(fj.http.post(f"/orgs/{ORG}/repos", json={"name": REPO, "private": True}))
    team_id = fj.team_id(ORG, TEAM)
    local = fj.create_local_user("localbob")
    fj.add_team_member(team_id, local["login"])
    return {"team_id": team_id, "local_member": local["login"]}
