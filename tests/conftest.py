# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest

from scim_bridge.config import Settings
from scim_bridge.forge_targets import FORGE_EXT_URN
from scim_bridge.main import create_app
from scim_bridge.models import Base

from .fake_forgejo import FakeForgejo

TOKEN = "test-token-0123456789abcdef"
AUTH_SOURCE_ID = 7
BASE = "/scim/v2"


@pytest.fixture
def fake() -> FakeForgejo:
    f = FakeForgejo()
    f.add_user("root", is_admin=True)  # local admin, unmanaged
    f.add_team("acme", "Developers")
    f.add_team("acme", "ops")
    f.add_repo("acme/api")
    f.add_repo("acme/web")
    return f


@pytest.fixture
def settings_factory(tmp_path) -> Callable[..., Settings]:
    def make(**overrides: Any) -> Settings:
        db_url = os.environ.get("TEST_DATABASE_URL") or f"sqlite+aiosqlite:///{tmp_path}/test.db"
        values: dict[str, Any] = dict(
            scim_bearer_token=TOKEN,
            forgejo_url="http://forgejo.test",
            forgejo_token="forgejo-admin-token",
            database_url=db_url,
            protected_usernames="root,breakglass",
            retry_interval_seconds=0,
            forgejo_max_retries=0,
            forgejo_auth_source_id=AUTH_SOURCE_ID,
        )
        values.update(overrides)
        return Settings(**values)

    return make


@pytest.fixture
def settings(settings_factory) -> Settings:
    return settings_factory()


@pytest.fixture
async def app(settings, fake):
    application = create_app(settings, forgejo_transport=fake.transport())
    async with application.router.lifespan_context(application):
        yield application
        if os.environ.get("TEST_DATABASE_URL"):
            engine = application.state.sessionmaker.kw["bind"]
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.drop_all)


@pytest.fixture
async def client(app) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://bridge.test",
        headers={"Authorization": f"Bearer {TOKEN}"},
    ) as c:
        yield c


# ---- payload helpers -------------------------------------------------------------------


def user_payload(username: str, active: bool = True, **extra: Any) -> dict[str, Any]:
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": username,
        "externalId": f"ext-{username}",
        "active": active,
        "name": {"givenName": username.title(), "familyName": "Tester"},
        "displayName": f"{username.title()} Tester",
        "emails": [{"value": f"{username}@corp.example.com", "primary": True}],
        **extra,
    }


def group_payload(name: str, members: list[str], forge: Any = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": name,
        "members": [{"value": m} for m in members],
    }
    if forge is not None:
        body["schemas"].append(FORGE_EXT_URN)
        body[FORGE_EXT_URN] = {"forge": forge}
    return body


def patch(*ops: dict[str, Any]) -> dict[str, Any]:
    return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": list(ops)}


async def create_user(client: httpx.AsyncClient, username: str, **kw: Any) -> dict[str, Any]:
    r = await client.post(f"{BASE}/Users", json=user_payload(username, **kw))
    assert r.status_code == 201, r.text
    return r.json()


async def create_group(
    client: httpx.AsyncClient, name: str, members: list[str], forge: Any = None
) -> dict[str, Any]:
    r = await client.post(f"{BASE}/Groups", json=group_payload(name, members, forge))
    assert r.status_code == 201, r.text
    return r.json()
