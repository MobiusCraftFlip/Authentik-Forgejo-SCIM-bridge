# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests: username normalization, forge parsing, SCIM helpers."""

from __future__ import annotations

import pytest

from scim_bridge.config import Settings
from scim_bridge.forge_targets import (
    FORGE_EXT_URN,
    ForgeTarget,
    ForgeTargetError,
    max_permission,
    parse_forge_targets,
)
from scim_bridge.scim import ScimError, normalize_patch, parse_eq_filter, parse_group
from scim_bridge.username import normalize_username


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("alice", "alice"),
        ("Alice.Smith", "Alice.Smith"),
        ("alice@example.com", "alice-example.com"),
        ("José Núñez", "Jose-Nunez"),
        ("--weird__name..", "weird_name"),
        ("o'brien", "obrien"),
        ("a" * 60, "a" * 40),
    ],
)
def test_normalize_username(raw, expected):
    assert normalize_username(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "@@@", "---"])
def test_normalize_username_rejects_empty(raw):
    with pytest.raises(ValueError):
        normalize_username(raw)


class TestForgeTargets:
    def test_single_object_team(self):
        assert parse_forge_targets({"team": "Acme/Developers"}) == [
            ForgeTarget("team", "acme/developers")
        ]

    def test_list_and_default_permission(self):
        targets = parse_forge_targets(
            [{"team": "acme/ops"}, {"repo": "acme/api"}], default_permission="write"
        )
        assert targets == [
            ForgeTarget("team", "acme/ops"),
            ForgeTarget("repo", "acme/api", "write"),
        ]

    def test_json_string(self):
        assert parse_forge_targets('{"repo": "acme/api", "permission": "ADMIN"}') == [
            ForgeTarget("repo", "acme/api", "admin")
        ]

    def test_duplicates_keep_highest_permission(self):
        targets = parse_forge_targets(
            [
                {"repo": "acme/api", "permission": "read"},
                {"repo": "ACME/api", "permission": "admin"},
            ]
        )
        assert targets == [ForgeTarget("repo", "acme/api", "admin")]

    @pytest.mark.parametrize("empty", [None, "", [], {}])
    def test_empty(self, empty):
        assert parse_forge_targets(empty) == []

    @pytest.mark.parametrize(
        "bad",
        [
            {"team": "no-slash"},
            {"repo": "a/b/c"},
            {"repo": "acme/api", "permission": "owner"},
            {"team": "a/b", "repo": "a/b"},
            {"nothing": 1},
            "not json",
            42,
            [1],
        ],
    )
    def test_invalid(self, bad):
        with pytest.raises(ForgeTargetError):
            parse_forge_targets(bad)

    def test_max_permission(self):
        assert max_permission(["read", None, "admin", "write"]) == "admin"
        assert max_permission([None]) is None


class TestScimHelpers:
    def test_eq_filter(self):
        assert parse_eq_filter('userName eq "bob"') == ("userName", "bob")

    def test_unsupported_filter(self):
        with pytest.raises(ScimError) as e:
            parse_eq_filter('userName sw "b"')
        assert e.value.scim_type == "invalidFilter"

    def test_invalid_filter(self):
        with pytest.raises(ScimError):
            parse_eq_filter("this is not a filter")

    def test_remove_with_value_is_rewritten(self):
        body = normalize_patch(
            {"Operations": [{"op": "Remove", "path": "members", "value": [{"value": "u1"}]}]}
        )
        assert body["Operations"] == [{"op": "remove", "path": 'members[value eq "u1"]'}]

    def test_forge_path_is_moved_under_extension(self):
        body = normalize_patch(
            {"Operations": [{"op": "replace", "path": "forge", "value": {"team": "a/b"}}]},
            default_permission="write",
        )
        assert body["Operations"] == [
            {"op": "replace", "path": f"{FORGE_EXT_URN}:forge", "value": [{"team": "a/b"}]}
        ]

    def test_pathless_forge_value(self):
        body = normalize_patch(
            {"Operations": [{"op": "replace", "value": {"forge": [{"repo": "a/b"}]}}]},
            default_permission="read",
        )
        assert body["Operations"][0]["value"] == {
            FORGE_EXT_URN: {"forge": [{"repo": "a/b", "permission": "read"}]}
        }

    def test_parse_group_accepts_top_level_forge_and_unknown_attrs(self):
        group, targets = parse_group(
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                "displayName": "devs",
                "forge": {"team": "acme/devs"},
                "authentikSpecific": "ignored",
            },
            "write",
        )
        assert group.display_name == "devs"
        assert targets == [{"team": "acme/devs"}]


def test_settings_protected_and_source():
    s = Settings(
        scim_bearer_token="x" * 20,
        forgejo_url="http://f/",
        forgejo_token="t",
        protected_usernames=" Root , breakglass,",
        forgejo_auth_source_id=3,
        scim_base_path="scim/v2/",
    )
    assert s.is_protected("ROOT") and s.is_protected("breakglass") and not s.is_protected("bob")
    assert s.forgejo_url == "http://f"
    assert s.scim_base_path == "/scim/v2"
    assert s.is_authentik_managed({"source_id": 3})
    assert not s.is_authentik_managed({"source_id": 0})
    assert not s.is_authentik_managed(None)
