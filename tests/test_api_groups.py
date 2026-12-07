# SPDX-License-Identifier: GPL-3.0-or-later
"""API tests: SCIM Groups, forge reconciliation and isolation of unmanaged access."""

from __future__ import annotations

from scim_bridge.forge_targets import FORGE_EXT_URN
from scim_bridge.main import run_retry_pass

from .conftest import BASE, create_group, create_user, group_payload, patch


async def test_group_grants_and_member_removal(client, fake):
    a = await create_user(client, "alice")
    b = await create_user(client, "bob")
    g = await create_group(
        client,
        "devs",
        [a["id"], b["id"]],
        [{"team": "acme/Developers"}, {"repo": "acme/api", "permission": "admin"}],
    )
    assert g[FORGE_EXT_URN]["forge"] == [
        {"team": "acme/developers"},
        {"repo": "acme/api", "permission": "admin"},
    ]
    assert {m["value"] for m in g["members"]} == {a["id"], b["id"]}
    assert fake.team("acme", "Developers")["members"] == {"alice", "bob"}
    assert fake.repos["acme/api"] == {"alice": "admin", "bob": "admin"}

    # authentik-style member removal (remove + value)
    r = await client.patch(
        f"{BASE}/Groups/{g['id']}",
        json=patch({"op": "remove", "path": "members", "value": [{"value": b["id"]}]}),
    )
    assert r.status_code == 200
    assert fake.team("acme", "Developers")["members"] == {"alice"}
    assert fake.repos["acme/api"] == {"alice": "admin"}

    r = await client.patch(
        f"{BASE}/Groups/{g['id']}",
        json=patch({"op": "add", "path": "members", "value": [{"value": b["id"]}]}),
    )
    assert fake.team("acme", "Developers")["members"] == {"alice", "bob"}


async def test_forge_shapes(client, fake):
    a = await create_user(client, "alice")
    body = group_payload("single", [a["id"]])
    body["forge"] = {"repo": "acme/web"}  # top-level, single object
    r = await client.post(f"{BASE}/Groups", json=body)
    assert r.status_code == 201
    assert fake.repos["acme/web"]["alice"] == "write"

    body = group_payload("json", [a["id"]])
    body[FORGE_EXT_URN] = {"forge": '[{"team": "acme/ops"}]'}
    body["schemas"].append(FORGE_EXT_URN)
    r = await client.post(f"{BASE}/Groups", json=body)
    assert r.status_code == 201
    assert "alice" in fake.team("acme", "ops")["members"]


async def test_invalid_forge_rejected(client):
    r = await client.post(f"{BASE}/Groups", json=group_payload("bad", [], {"team": "nope"}))
    assert r.status_code == 400
    assert r.json()["scimType"] == "invalidValue"


async def test_clearing_forge_removes_only_bridge_grants(client, fake):
    fake.repos["acme/api"]["root"] = "admin"  # unmanaged collaborator
    fake.team("acme", "ops")["members"].add("root")
    a = await create_user(client, "alice")
    g = await create_group(client, "devs", [a["id"]], [{"team": "acme/ops"}, {"repo": "acme/api"}])
    r = await client.put(f"{BASE}/Groups/{g['id']}", json=group_payload("devs", [a["id"]]))
    assert r.status_code == 200
    assert r.json()[FORGE_EXT_URN]["forge"] == []
    assert fake.team("acme", "ops")["members"] == {"root"}
    assert fake.repos["acme/api"] == {"root": "admin"}


async def test_preexisting_access_is_preserved(client, fake):
    a = await create_user(client, "alice")
    b = await create_user(client, "bob")
    fake.team("acme", "Developers")["members"].add("alice")  # added manually before the bridge
    fake.repos["acme/api"]["bob"] = "read"  # manual read access
    g = await create_group(
        client,
        "devs",
        [a["id"], b["id"]],
        [{"team": "acme/developers"}, {"repo": "acme/api", "permission": "write"}],
    )
    assert fake.repos["acme/api"]["bob"] == "write"
    await client.delete(f"{BASE}/Groups/{g['id']}")
    assert "alice" in fake.team("acme", "Developers")["members"]
    assert fake.repos["acme/api"]["bob"] == "read"  # original permission restored
    assert "alice" not in fake.repos["acme/api"]


async def test_overlapping_groups(client, fake):
    a = await create_user(client, "alice")
    g1 = await create_group(
        client,
        "readers",
        [a["id"]],
        [{"repo": "acme/api", "permission": "read"}, {"team": "acme/ops"}],
    )
    g2 = await create_group(
        client,
        "admins",
        [a["id"]],
        [{"repo": "acme/api", "permission": "admin"}, {"team": "acme/ops"}],
    )
    assert fake.repos["acme/api"]["alice"] == "admin"
    await client.delete(f"{BASE}/Groups/{g2['id']}")
    assert fake.repos["acme/api"]["alice"] == "read"
    assert "alice" in fake.team("acme", "ops")["members"]
    await client.delete(f"{BASE}/Groups/{g1['id']}")
    assert "alice" not in fake.repos["acme/api"]
    assert "alice" not in fake.team("acme", "ops")["members"]


async def test_permission_change_and_patch_forge(client, fake):
    a = await create_user(client, "alice")
    g = await create_group(client, "devs", [a["id"]], [{"repo": "acme/api", "permission": "read"}])
    r = await client.patch(
        f"{BASE}/Groups/{g['id']}",
        json=patch(
            {
                "op": "replace",
                "path": f"{FORGE_EXT_URN}:forge",
                "value": [{"repo": "acme/api", "permission": "write"}, {"team": "acme/ops"}],
            }
        ),
    )
    assert r.status_code == 200, r.text
    assert fake.repos["acme/api"]["alice"] == "write"
    assert "alice" in fake.team("acme", "ops")["members"]
    # The permission change was an update, not a revoke + grant.
    assert ("DELETE", "/repos/acme/api/collaborators/alice") not in fake.calls

    r = await client.patch(
        f"{BASE}/Groups/{g['id']}", json=patch({"op": "remove", "path": "forge"})
    )
    assert r.status_code == 200
    assert "alice" not in fake.repos["acme/api"]


async def test_authentik_whole_group_patch_with_json_string_forge(client, fake):
    """authentik 2026.x updates groups with one path-less replace of the whole resource, and the
    blueprint mapping sends `forge` as a JSON string (so its change detection sees removals)."""
    a = await create_user(client, "alice")
    g = await create_group(
        client, "devs", [a["id"]], '[{"repo":"acme/api","permission":"read"},{"team":"acme/ops"}]'
    )
    assert fake.repos["acme/api"]["alice"] == "read"
    assert "alice" in fake.team("acme", "ops")["members"]

    def whole(forge_json: str) -> dict:
        return patch(
            {
                "op": "replace",
                "value": {
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group", FORGE_EXT_URN],
                    "displayName": "devs",
                    "externalId": "ak-group-1",
                    FORGE_EXT_URN: {"forge": forge_json},
                },
            }
        )

    # Remove one target: only that access goes.
    r = await client.patch(f"{BASE}/Groups/{g['id']}", json=whole('[{"team":"acme/ops"}]'))
    assert r.status_code == 200, r.text
    assert "alice" not in fake.repos["acme/api"]
    assert "alice" in fake.team("acme", "ops")["members"]
    assert r.json()[FORGE_EXT_URN]["forge"] == [{"team": "acme/ops"}]

    # Clear: everything the group granted goes, membership stays.
    r = await client.patch(f"{BASE}/Groups/{g['id']}", json=whole("[]"))
    assert r.status_code == 200, r.text
    assert "alice" not in fake.team("acme", "ops")["members"]
    assert [m["value"] for m in r.json()["members"]] == [a["id"]]


async def test_display_name_patch_keeps_forge(client, fake):
    a = await create_user(client, "alice")
    g = await create_group(client, "devs", [a["id"]], [{"team": "acme/ops"}])
    r = await client.patch(
        f"{BASE}/Groups/{g['id']}",
        json=patch({"op": "replace", "path": "displayName", "value": "developers"}),
    )
    assert r.json()["displayName"] == "developers"
    assert r.json()[FORGE_EXT_URN]["forge"] == [{"team": "acme/ops"}]
    assert "alice" in fake.team("acme", "ops")["members"]


async def test_unknown_members_and_inactive_users(client, fake):
    a = await create_user(client, "alice", active=False)
    g = await create_group(client, "devs", [a["id"], "not-a-user"], [{"team": "acme/ops"}])
    assert [m["value"] for m in g["members"]] == [a["id"]]
    assert "alice" not in fake.team("acme", "ops")["members"]


async def test_missing_team_marks_group_for_retry(client, fake, app):
    a = await create_user(client, "alice")
    await create_group(client, "devs", [a["id"]], [{"team": "acme/future"}])
    assert (await run_retry_pass(app))["groups"] == 1
    fake.add_team("acme", "future")
    await run_retry_pass(app)
    assert "alice" in fake.team("acme", "future")["members"]
    assert (await run_retry_pass(app))["groups"] == 0


async def test_group_filter_and_not_found(client):
    await create_group(client, "devs", [])
    r = await client.get(f"{BASE}/Groups", params={"filter": 'displayName eq "devs"'})
    assert r.json()["totalResults"] == 1
    assert (await client.get(f"{BASE}/Groups/missing")).status_code == 404
    assert (await client.delete(f"{BASE}/Groups/missing")).status_code == 404


async def test_protected_user_keeps_access(client, fake):
    from .conftest import AUTH_SOURCE_ID

    fake.add_user("breakglass", source_id=AUTH_SOURCE_ID)
    u = await create_user(client, "breakglass")
    g = await create_group(client, "admins", [u["id"]], [{"team": "acme/ops"}])
    assert "breakglass" in fake.team("acme", "ops")["members"]
    await client.delete(f"{BASE}/Groups/{g['id']}")
    assert "breakglass" in fake.team("acme", "ops")["members"]
