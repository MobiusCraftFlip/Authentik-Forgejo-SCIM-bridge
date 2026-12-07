# SPDX-License-Identifier: GPL-3.0-or-later
"""authentik → bridge → Forgejo, end to end.

Tests run in file order and share one authentik user ("alice") through her lifecycle:
provisioned → logs in via OIDC → granted access by a group → deactivated → re-activated →
group `forge` cleared. Every change is made in authentik; every check is made in Forgejo.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import (
    AUTH_SOURCE_ID,
    ORG,
    REPO,
    TEAM,
    Authentik,
    Forgejo,
    oidc_login,
    unique,
    wait_for,
)

PASSWORD = "Alice-e2e-pass-1234"


@pytest.fixture(scope="module")
def alice(ak: Authentik) -> dict[str, Any]:
    return ak.create_user(unique("alice"), PASSWORD)


@pytest.fixture(scope="module")
def devs(ak: Authentik, alice: dict, fj: Forgejo, forge: dict) -> dict[str, Any]:
    # Alice must exist in Forgejo first, so the group push can reference her.
    wait_for(lambda: fj.user(alice["username"]), "alice provisioned")
    return ak.create_group(
        unique("devs"),
        {"forge": [{"team": f"{ORG}/{TEAM}"}, {"repo": f"{ORG}/{REPO}", "permission": "read"}]},
        [alice["pk"]],
    )


def has_access(fj: Forgejo, forge: dict, user: str) -> tuple[bool, str | None]:
    return fj.in_team(forge["team_id"], user), fj.collaborator_permission(ORG, REPO, user)


def test_blueprint_applied(ak: Authentik):
    app = ak.get("/core/applications/forgejo/")
    assert app["provider_obj"]["name"] == "Forgejo OIDC"
    scim = ak.get("/providers/scim/", search="Forgejo SCIM bridge")["results"]
    assert scim and scim[0]["url"] == "http://bridge:8080/scim/v2"
    assert scim[0]["pk"] in app["backchannel_providers"]


def test_user_provisioned_on_authentik_source(fj: Forgejo, alice: dict):
    user = wait_for(lambda: fj.admin_user(alice["username"]), "alice in Forgejo")
    assert user["source_id"] == AUTH_SOURCE_ID
    # login_name == OIDC `sub` (authentik's hashed user id, sent over SCIM as externalId).
    assert user["login_name"] == alice["uid"]
    assert user["email"] == alice["email"]
    assert not user["prohibit_login"]


def test_oidc_login_lands_on_provisioned_account(fj: Forgejo, alice: dict):
    wait_for(lambda: fj.admin_user(alice["username"]), "alice in Forgejo")
    result = oidc_login(alice["username"], PASSWORD)
    assert not result.hit_link_account, f"Forgejo asked to link an account: {result.chain}"
    assert result.signed_in_as() == alice["username"], f"not signed in: {result.chain}"
    # No second account was auto-registered.
    assert len(fj.users_with_email(alice["email"])) == 1


def test_group_forge_grants_team_and_repo(fj: Forgejo, forge: dict, alice: dict, devs: dict):
    name = alice["username"]
    wait_for(lambda: has_access(fj, forge, name) == (True, "read"), "team + read collaborator")


def test_deactivation_offboards(
    ak: Authentik, fj: Forgejo, forge: dict, alice: dict, devs: dict, bridge_db
):
    name = alice["username"]
    wait_for(lambda: has_access(fj, forge, name) == (True, "read"), "access before offboarding")
    fj.add_ssh_key(name)
    assert fj.ssh_keys(name)

    ak.set_active(alice["pk"], False)

    wait_for(lambda: fj.admin_user(name)["prohibit_login"], "login prohibited")
    wait_for(lambda: has_access(fj, forge, name) == (False, None), "access removed")
    wait_for(lambda: fj.ssh_keys(name) == [], "ssh keys revoked")

    # Every offboarding step (incl. token revocation via sudo) finished against real Forgejo.
    def steps_done():
        row = bridge_db.execute(
            "SELECT offboarding_state FROM user_mappings WHERE forgejo_username_lower = %s",
            (name.lower(),),
        ).fetchone()
        state = (row or [None])[0] or {}
        return (
            all(
                state.get(step, {}).get("status") in ("done", "skipped")
                for step in ("lockout", "access", "ssh_keys", "tokens")
            )
            and state
        )

    wait_for(steps_done, "offboarding steps recorded as done")
    # The account itself is kept (history preserved).
    assert fj.user(name) is not None
    # The pre-existing, non-SCIM team member is untouched.
    assert fj.in_team(forge["team_id"], forge["local_member"])


def test_reactivation_restores_access(
    ak: Authentik, fj: Forgejo, forge: dict, alice: dict, devs: dict
):
    name = alice["username"]
    ak.set_active(alice["pk"], True)
    wait_for(lambda: not fj.admin_user(name)["prohibit_login"], "login allowed again")
    wait_for(lambda: has_access(fj, forge, name) == (True, "read"), "access restored")
    # Revoked keys stay revoked.
    assert fj.ssh_keys(name) == []
    result = oidc_login(name, PASSWORD)
    assert result.signed_in_as() == name, result.chain


def test_clearing_forge_removes_only_bridge_access(
    ak: Authentik, fj: Forgejo, forge: dict, alice: dict, devs: dict
):
    name = alice["username"]
    wait_for(lambda: has_access(fj, forge, name) == (True, "read"), "access before clearing")
    ak.set_group_attributes(devs["pk"], {})
    wait_for(lambda: has_access(fj, forge, name) == (False, None), "bridge grants revoked")
    assert fj.in_team(forge["team_id"], forge["local_member"])
    assert not fj.admin_user(name)["prohibit_login"]


def test_local_forgejo_account_is_not_adopted(ak: Authentik, fj: Forgejo):
    """An authentik user whose name matches a local Forgejo account must not take it over."""
    local = fj.create_local_user(unique("local"))
    before = fj.admin_user(local["login"])
    ak.create_user(local["login"], PASSWORD)
    # Give authentik time to push (the bridge answers 409); nothing may change.
    with pytest.raises(AssertionError):
        wait_for(
            lambda: fj.admin_user(local["login"]) != before, "local account changed", timeout=20
        )
    after = fj.admin_user(local["login"])
    assert after["source_id"] == 0 and not after["prohibit_login"]
