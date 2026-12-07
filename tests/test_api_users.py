# SPDX-License-Identifier: GPL-3.0-or-later
"""API tests: SCIM Users, identity/adoption, offboarding and re-activation."""

from __future__ import annotations

import logging

import httpx
import pytest

from scim_bridge.main import create_app, run_retry_pass

from .conftest import AUTH_SOURCE_ID, BASE, create_group, create_user, patch, user_payload


async def test_healthz_is_public(app):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://t"
    ) as anon:
        assert (await anon.get("/healthz")).status_code == 200
        assert (await anon.get("/readyz")).json() == {"status": "ok"}
        r = await anon.get(f"{BASE}/Users")
        assert r.status_code == 401
        assert r.headers["content-type"].startswith("application/scim+json")
        assert r.json()["status"] == "401"
        r = await anon.get(f"{BASE}/Users", headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401


async def test_service_provider_config(client):
    r = await client.get(f"{BASE}/ServiceProviderConfig")
    assert r.status_code == 200
    assert r.json()["patch"]["supported"] is True


async def test_create_user_binds_auth_source(client, fake):
    u = await create_user(client, "Alice.Smith")
    assert u["userName"] == "Alice.Smith" and u["active"] is True
    fj = fake.users["alice.smith"]
    assert fj["source_id"] == AUTH_SOURCE_ID
    # login_name == externalId == authentik's OIDC `sub` (hashed user ID), so no linking prompt.
    assert fj["login_name"] == "ext-Alice.Smith"
    assert fj["email"] == "Alice.Smith@corp.example.com"
    assert fj["full_name"] == "Alice.Smith Tester"

    r = await client.get(f"{BASE}/Users/{u['id']}")
    assert r.json()["emails"][0]["value"] == "Alice.Smith@corp.example.com"


async def test_duplicate_user_conflict(client):
    await create_user(client, "bob")
    r = await client.post(f"{BASE}/Users", json=user_payload("bob"))
    assert r.status_code == 409
    assert r.json()["scimType"] == "uniqueness"


async def test_list_and_filter_users(client):
    a = await create_user(client, "alice")
    await create_user(client, "bob")
    r = await client.get(f"{BASE}/Users", params={"filter": 'userName eq "alice"'})
    body = r.json()
    assert body["totalResults"] == 1 and body["Resources"][0]["id"] == a["id"]
    r = await client.get(f"{BASE}/Users", params={"startIndex": 2, "count": 1})
    assert r.json()["totalResults"] == 2 and len(r.json()["Resources"]) == 1
    r = await client.get(f"{BASE}/Users", params={"filter": 'title eq "x"'})
    assert r.status_code == 400


async def test_adopts_existing_authentik_user(client, fake):
    fake.add_user("carol", source_id=AUTH_SOURCE_ID, email="old@corp.example.com")
    u = await create_user(client, "carol")
    assert u["userName"] == "carol"
    assert fake.users["carol"]["email"] == "carol@corp.example.com"
    assert ("POST", "/admin/users") not in fake.calls
    assert fake.users["carol"]["login_name"] == "ext-carol"


async def test_login_name_follows_external_id(client, fake, caplog):
    u = await create_user(client, "frank")
    with caplog.at_level(logging.INFO, logger="scim_bridge.audit"):
        r = await client.put(
            f"{BASE}/Users/{u['id']}", json=user_payload("frank", externalId="new-sub")
        )
    assert r.status_code == 200, r.text
    assert fake.users["frank"]["login_name"] == "new-sub"
    assert fake.users["frank"]["source_id"] == AUTH_SOURCE_ID
    assert any(
        getattr(rec, "audit", {}).get("event") == "user.login_name_updated"
        for rec in caplog.records
    )
    # Unchanged on the next sync: no extra Forgejo edit.
    before = len(fake.mutations())
    await client.put(f"{BASE}/Users/{u['id']}", json=user_payload("frank", externalId="new-sub"))
    assert len(fake.mutations()) == before


async def test_login_name_from_username_mode(settings_factory, fake):
    app = create_app(settings_factory(forgejo_login_name_attribute="userName"), fake.transport())
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://t",
            headers={"Authorization": f"Bearer {app.state.settings.scim_bearer_token}"},
        ) as c,
    ):
        await create_user(c, "Gina")
    assert fake.users["gina"]["login_name"] == "Gina"


async def test_refuses_local_account_with_same_name(client, fake, caplog):
    fake.add_user("dave", source_id=0)
    with caplog.at_level(logging.INFO, logger="scim_bridge.audit"):
        r = await client.post(f"{BASE}/Users", json=user_payload("dave"))
    assert r.status_code == 409
    assert "authentication source" in r.json()["detail"]
    assert fake.mutations() == []
    assert any(
        getattr(rec, "audit", {}).get("event") == "user.adoption_refused" for rec in caplog.records
    )


async def test_adoption_disabled(settings_factory, fake):
    app = create_app(settings_factory(adopt_existing_users=False), fake.transport())
    fake.add_user("erin", source_id=AUTH_SOURCE_ID)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://t",
            headers={"Authorization": f"Bearer {app.state.settings.scim_bearer_token}"},
        ) as c,
    ):
        r = await c.post(f"{BASE}/Users", json=user_payload("erin"))
        assert r.status_code == 409


async def test_invalid_user_payload(client):
    r = await client.post(f"{BASE}/Users", json={"schemas": [], "active": True})
    assert r.status_code == 400
    r = await client.post(f"{BASE}/Users", content=b"{not json")
    assert r.status_code == 400


async def test_offboarding_and_reactivation(client, fake, caplog):
    u = await create_user(client, "frank")
    fake.keys["frank"] = [{"id": 1, "title": "laptop", "fingerprint": "SHA256:x", "key": "k"}]
    fake.tokens["frank"] = [{"id": 9, "name": "ci", "scopes": []}]
    await create_group(
        client, "devs", [u["id"]], [{"team": "acme/developers"}, {"repo": "acme/api"}]
    )
    assert "frank" in fake.team("acme", "Developers")["members"]
    assert fake.repos["acme/api"]["frank"] == "write"

    with caplog.at_level(logging.INFO, logger="scim_bridge.audit"):
        r = await client.patch(
            f"{BASE}/Users/{u['id']}",
            json=patch({"op": "replace", "path": "active", "value": False}),
        )
    assert r.status_code == 200 and r.json()["active"] is False
    fj = fake.users["frank"]
    assert fj["prohibit_login"] is True and fj["active"] is False
    assert "frank" not in fake.team("acme", "Developers")["members"]
    assert "frank" not in fake.repos["acme/api"]
    assert fake.keys["frank"] == [] and fake.tokens["frank"] == []
    events = [getattr(r, "audit", {}) for r in caplog.records]
    names = {e.get("event") for e in events}
    assert {
        "user.locked",
        "forgejo.team_member_removed",
        "forgejo.collaborator_revoked",
        "forgejo.ssh_key_revoked",
        "forgejo.access_token_revoked",
        "user.offboarded",
    } <= names
    locked = next(e for e in events if e.get("event") == "user.locked")
    assert locked["forgejo_username"] == "frank" and locked["request_id"]
    assert locked["scim_operation"].startswith("PATCH ")
    assert locked["after"] == {"prohibit_login": True, "active": False}

    # Re-activation: unlocked, group access re-applied, credentials stay revoked.
    payload = user_payload("frank", active=True)
    r = await client.put(f"{BASE}/Users/{u['id']}", json=payload)
    assert r.status_code == 200 and r.json()["active"] is True
    assert fj["prohibit_login"] is False and fj["active"] is True
    assert "frank" in fake.team("acme", "Developers")["members"]
    assert fake.repos["acme/api"]["frank"] == "write"
    assert fake.keys["frank"] == [] and fake.tokens["frank"] == []


async def test_delete_user_offboards_and_keeps_account(client, fake):
    u = await create_user(client, "gina")
    r = await client.delete(f"{BASE}/Users/{u['id']}")
    assert r.status_code == 204
    assert "gina" in fake.users  # never deleted from Forgejo
    assert fake.users["gina"]["prohibit_login"] is True
    assert (await client.get(f"{BASE}/Users/{u['id']}")).status_code == 404

    # Re-provisioning the same userName revives and unlocks the same Forgejo account.
    u2 = await create_user(client, "gina")
    assert u2["id"] != u["id"]
    assert fake.users["gina"]["prohibit_login"] is False


async def test_protected_user_is_never_locked(client, fake):
    fake.add_user("breakglass", source_id=AUTH_SOURCE_ID)
    u = await create_user(client, "breakglass")
    fake.keys["breakglass"] = [{"id": 5, "title": "k", "fingerprint": "f", "key": "k"}]
    r = await client.patch(
        f"{BASE}/Users/{u['id']}", json=patch({"op": "replace", "value": {"active": False}})
    )
    assert r.status_code == 200
    assert fake.users["breakglass"]["prohibit_login"] is False
    assert len(fake.keys["breakglass"]) == 1
    await client.delete(f"{BASE}/Users/{u['id']}")
    assert fake.users["breakglass"]["prohibit_login"] is False


async def test_source_changed_user_is_left_alone(client, fake):
    u = await create_user(client, "hank")
    fake.users["hank"]["source_id"] = 0  # admin moved account to local auth
    r = await client.patch(
        f"{BASE}/Users/{u['id']}", json=patch({"op": "replace", "path": "active", "value": False})
    )
    assert r.status_code == 200
    assert fake.users["hank"]["prohibit_login"] is False


async def test_failed_step_is_retried_idempotently(client, fake, app):
    u = await create_user(client, "ivy")
    fake.keys["ivy"] = [{"id": 3, "title": "k", "fingerprint": "f", "key": "k"}]
    fake.fail.append(("GET", r"^/users/ivy/tokens"))
    r = await client.patch(
        f"{BASE}/Users/{u['id']}", json=patch({"op": "replace", "path": "active", "value": False})
    )
    assert r.status_code == 200
    assert fake.users["ivy"]["prohibit_login"] is True and fake.keys["ivy"] == []

    fake.fail.clear()
    fake.tokens["ivy"] = [{"id": 4, "name": "t", "scopes": []}]
    before = len([c for c in fake.calls if c == ("PATCH", "/admin/users/ivy")])
    stats = await run_retry_pass(app)
    assert stats["users"] == 1
    assert fake.tokens["ivy"] == []
    # Completed steps (lockout) were not repeated.
    assert len([c for c in fake.calls if c == ("PATCH", "/admin/users/ivy")]) == before
    assert (await run_retry_pass(app))["users"] == 0


async def test_rename_user(client, fake):
    u = await create_user(client, "jack")
    await create_group(client, "devs", [u["id"]], [{"team": "acme/ops"}])
    r = await client.put(f"{BASE}/Users/{u['id']}", json=user_payload("jackson"))
    assert r.status_code == 200
    assert "jackson" in fake.users and "jack" not in fake.users
    # Grants follow the rename; removal still works.
    r = await client.delete(f"{BASE}/Users/{u['id']}")
    assert "jackson" not in fake.team("acme", "ops")["members"]


@pytest.mark.parametrize("value", ["False", "false"])
async def test_string_active_values(client, fake, value):
    u = await create_user(client, "kim")
    r = await client.patch(
        f"{BASE}/Users/{u['id']}", json=patch({"op": "replace", "path": "active", "value": value})
    )
    assert r.status_code == 200
    assert fake.users["kim"]["prohibit_login"] is True


async def test_failed_access_removal_keeps_grant_for_retry(client, fake, app):
    u = await create_user(client, "lena")
    await create_group(client, "devs", [u["id"]], [{"team": "acme/ops"}])
    fake.fail.append(("DELETE", r"^/teams/\d+/members/lena"))
    r = await client.patch(
        f"{BASE}/Users/{u['id']}", json=patch({"op": "replace", "path": "active", "value": False})
    )
    assert r.status_code == 200
    assert fake.users["lena"]["prohibit_login"] is True
    assert "lena" in fake.team("acme", "ops")["members"]

    fake.fail.clear()
    assert (await run_retry_pass(app))["users"] == 1
    assert "lena" not in fake.team("acme", "ops")["members"]


@pytest.mark.parametrize("domain", ["corp.local", "e2e.test", "home.arpa"])
async def test_special_use_email_domains_accepted(client, fake, domain):
    """Internal directories often use reserved TLDs; they must not block provisioning."""
    email = f"henry@{domain}"
    r = await client.post(
        f"{BASE}/Users",
        json=user_payload("henry", emails=[{"value": email, "primary": True}]),
    )
    assert r.status_code == 201, r.text
    assert fake.users["henry"]["email"] == email
