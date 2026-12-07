# SPDX-License-Identifier: GPL-3.0-or-later
"""SCIM 2.0 protocol layer built on ``scim2-models``.

The library provides resource models, PATCH application, filter parsing and the error envelope.
This module adds the bridge's ``forge`` group extension and a few tolerance shims for what
authentik actually sends (e.g. ``remove`` operations that carry a ``value``).
"""

from __future__ import annotations

import copy
from typing import Any

import email_validator
from pydantic import ValidationError
from scim2_models import (
    URN,
    AuthenticationScheme,
    Bulk,
    ChangePassword,
    Context,
    EnterpriseUser,
    Error,
    ETag,
    Extension,
    Filter,
    Group,
    GroupMember,
    Meta,
    MultiValuedComplexAttribute,
    Patch,
    PatchOp,
    SCIMException,
    ScimFilter,
    ServiceProviderConfig,
    Sort,
    User,
)

from .forge_targets import FORGE_EXT_URN, ForgeTargetError, parse_forge_targets
from .models import GroupMapping, UserMapping

# scim2-models validates emails with pydantic's EmailStr (email-validator), which rejects
# special-use domains such as `.local`, `.test`, `.invalid`, `.localhost` or `.arpa`.
# Identity providers routinely hold internal addresses like that, and Forgejo accepts them, so
# allow them; syntax is still validated. Emptying this list is email-validator's documented knob.
email_validator.SPECIAL_USE_DOMAIN_NAMES[:] = []

SCIM_MEDIA_TYPE = "application/scim+json"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"

# User attributes persisted and echoed back (SCIM names).
USER_ATTRIBUTES = ("name", "displayName", "nickName", "title", "emails", "locale", "timezone")


class ForgeTargetAttr(MultiValuedComplexAttribute):
    team: str | None = None
    repo: str | None = None
    permission: str | None = None


class ForgeGroupExtension(Extension):
    __schema__ = URN(FORGE_EXT_URN)

    forge: list[ForgeTargetAttr] | None = None


ScimUser = User[EnterpriseUser]
ScimGroup = Group[ForgeGroupExtension]


class ScimError(Exception):
    def __init__(self, status: int, detail: str, scim_type: str | None = None):
        self.status = status
        self.detail = detail
        self.scim_type = scim_type
        super().__init__(detail)

    def body(self) -> dict[str, Any]:
        return Error(status=self.status, scim_type=self.scim_type, detail=self.detail).model_dump()

    @classmethod
    def from_library(cls, exc: SCIMException) -> ScimError:
        err = exc.to_error()
        return cls(int(err.status or 400), err.detail or str(exc), err.scim_type)

    @classmethod
    def from_validation(cls, exc: ValidationError) -> ScimError:
        parts = []
        for e in exc.errors():
            loc = ".".join(str(p) for p in e.get("loc", ()))
            parts.append(f"{loc}: {e.get('msg')}" if loc else str(e.get("msg")))
        return cls(400, "; ".join(parts)[:1000], "invalidValue")


def _wrap(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except SCIMException as e:
        raise ScimError.from_library(e) from e
    except ValidationError as e:
        raise ScimError.from_validation(e) from e


# ---- parsing ---------------------------------------------------------------------------


def _known_keys(model: type) -> set[str]:
    keys = {"schemas"}
    for name, field in model.model_fields.items():
        keys.add((field.serialization_alias or field.alias or name).lower())
    keys.update(u.lower() for u in (FORGE_EXT_URN, EnterpriseUser.__schema__))
    return keys


_USER_KEYS = _known_keys(ScimUser)
_GROUP_KEYS = _known_keys(ScimGroup)


def _drop_unknown(payload: dict[str, Any], known: set[str]) -> dict[str, Any]:
    """authentik property mappings may add arbitrary attributes; ignore what SCIM can't model."""
    return {k: v for k, v in payload.items() if k.lower() in known}


def parse_user(payload: dict[str, Any], replacement: bool = False) -> User:
    ctx = Context.RESOURCE_REPLACEMENT_REQUEST if replacement else Context.RESOURCE_CREATION_REQUEST
    return _wrap(ScimUser.model_validate, _drop_unknown(payload, _USER_KEYS), scim_ctx=ctx)


def split_forge(
    payload: dict[str, Any], default_permission: str
) -> tuple[dict[str, Any], list[dict]]:
    """Pull ``forge`` (top-level or extension) out of a group payload and normalize it."""
    body = dict(payload)
    raw = None
    for k in list(body):
        if k.lower() == FORGE_EXT_URN.lower():
            ext = body.pop(k)
            if isinstance(ext, dict):
                raw = next((v for ek, v in ext.items() if ek.lower() == "forge"), raw)
    for k in list(body):
        if k.lower() == "forge":
            top = body.pop(k)
            raw = raw if raw is not None else top
    try:
        targets = parse_forge_targets(raw, default_permission)
    except ForgeTargetError as e:
        raise ScimError(400, str(e), "invalidValue") from e
    body["schemas"] = [s for s in body.get("schemas", []) if s.lower() != FORGE_EXT_URN.lower()]
    return body, [t.to_dict() for t in targets]


def parse_group(
    payload: dict[str, Any], default_permission: str, replacement: bool = False
) -> tuple[Group, list[dict]]:
    body, targets = split_forge(payload, default_permission)
    ctx = Context.RESOURCE_REPLACEMENT_REQUEST if replacement else Context.RESOURCE_CREATION_REQUEST
    group = _wrap(ScimGroup.model_validate, _drop_unknown(body, _GROUP_KEYS), scim_ctx=ctx)
    return group, targets


# ---- rendering -------------------------------------------------------------------------


def _meta(resource_type: str, obj: Any, location: str) -> Meta:
    return Meta(
        resource_type=resource_type,
        created=obj.created_at,
        last_modified=obj.updated_at,
        location=location,
    )


def user_model(user: UserMapping, base_url: str) -> User:
    data: dict[str, Any] = {
        "schemas": [ScimUser.__schema__],
        "userName": user.scim_user_name,
        "active": bool(user.active),
    }
    if user.external_id:
        data["externalId"] = user.external_id
    data.update({k: v for k, v in (user.attributes or {}).items() if k in USER_ATTRIBUTES})
    model = ScimUser.model_validate(data)
    model.id = user.scim_id
    model.meta = _meta("User", user, f"{base_url}/Users/{user.scim_id}")
    return model


def group_model(group: GroupMapping, members: list[tuple[str, str]], base_url: str) -> Group:
    model = ScimGroup(
        display_name=group.display_name,
        external_id=group.external_id,
        members=[GroupMember(value=uid, display=name, type="User") for uid, name in members]
        or None,
    )
    model[ForgeGroupExtension] = ForgeGroupExtension(
        forge=[ForgeTargetAttr(**t) for t in group.forge_targets or []]
    )
    model.id = group.scim_id
    model.meta = _meta("Group", group, f"{base_url}/Groups/{group.scim_id}")
    return model


def dump(model: Any) -> dict[str, Any]:
    return model.model_dump(scim_ctx=Context.RESOURCE_QUERY_RESPONSE)


def render_user(user: UserMapping, base_url: str) -> dict[str, Any]:
    return dump(user_model(user, base_url))


def render_group(
    group: GroupMapping, members: list[tuple[str, str]], base_url: str
) -> dict[str, Any]:
    data = dump(group_model(group, members, base_url))
    # Always echo the forge extension (even when empty) so clients can see the stored targets.
    data.setdefault(FORGE_EXT_URN, {"forge": list(group.forge_targets or [])})
    if FORGE_EXT_URN not in data.get("schemas", []):
        data["schemas"] = [*data.get("schemas", []), FORGE_EXT_URN]
    return data


def list_response(resources: list[dict], total: int, start_index: int) -> dict[str, Any]:
    return {
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": len(resources),
        "Resources": resources,
    }


def service_provider_config(base_url: str) -> dict[str, Any]:
    spc = ServiceProviderConfig(
        patch=Patch(supported=True),
        bulk=Bulk(supported=False, max_operations=0, max_payload_size=0),
        filter=Filter(supported=True, max_results=200),
        change_password=ChangePassword(supported=False),
        sort=Sort(supported=False),
        etag=ETag(supported=False),
        authentication_schemes=[
            AuthenticationScheme(
                type="oauthbearertoken",
                name="Bearer Token",
                description="Static bearer token configured via SCIM_BEARER_TOKEN",
                primary=True,
            )
        ],
    )
    spc.meta = Meta(
        resource_type="ServiceProviderConfig", location=f"{base_url}/ServiceProviderConfig"
    )
    return dump(spc)


# ---- filters ---------------------------------------------------------------------------


def parse_eq_filter(expr: str, model: type = ScimUser) -> tuple[str, str]:
    """Parse a filter with the library; the bridge supports ``attr eq "value"`` only."""
    try:
        ast = ScimFilter[model](expr).ast
    except Exception as e:  # noqa: BLE001 - the library raises several parse error types
        raise ScimError(400, f"Invalid filter {expr!r}: {e}", "invalidFilter") from e
    op = getattr(getattr(ast, "op", None), "value", None)
    attr_path = getattr(ast, "attr_path", None)
    if op != "eq" or attr_path is None or attr_path.sub_attr:
        raise ScimError(
            400, f"Only 'attr eq \"value\"' filters are supported: {expr!r}", "invalidFilter"
        )
    return attr_path.attr, str(ast.value)


# ---- PATCH -----------------------------------------------------------------------------


def _ci(d: dict, key: str) -> Any:
    return next((v for k, v in d.items() if k.lower() == key), None)


def normalize_patch(body: dict[str, Any], default_permission: str | None = None) -> dict[str, Any]:
    """Make authentik/Azure-style PATCH bodies RFC 7644 compliant before validation.

    * ``{"op": "remove", "path": "members", "value": [{"value": "id"}]}`` becomes one
      ``members[value eq "id"]`` removal per member (RFC removals carry no value).
    * ``forge`` paths are moved under the forge extension URN and their values normalized.
    """
    ops_in = _ci(body, "operations")
    if not isinstance(ops_in, list) or not ops_in:
        raise ScimError(400, "PATCH body requires a non-empty Operations list", "invalidSyntax")
    ops: list[dict[str, Any]] = []
    for raw in ops_in:
        if not isinstance(raw, dict):
            raise ScimError(400, "Invalid PATCH operation", "invalidSyntax")
        op = str(_ci(raw, "op") or "").lower()
        path = _ci(raw, "path")
        value = _ci(raw, "value")
        if op == "remove" and isinstance(path, str) and "[" not in path and isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and item.get("value") is not None:
                    v = str(item["value"]).replace("\\", "\\\\").replace('"', '\\"')
                    ops.append({"op": "remove", "path": f'{path}[value eq "{v}"]'})
            continue
        if default_permission is not None:
            path, value = _normalize_forge_op(op, path, value, default_permission)
        entry: dict[str, Any] = {"op": op}
        if path:
            entry["path"] = path
        if op != "remove" or value is not None:
            entry["value"] = value
        ops.append(entry)
    return {"schemas": [PATCH_SCHEMA], "Operations": ops}


def _forge_value(value: Any, default_permission: str) -> list[dict]:
    try:
        return [t.to_dict() for t in parse_forge_targets(value, default_permission)]
    except ForgeTargetError as e:
        raise ScimError(400, str(e), "invalidValue") from e


def _normalize_forge_op(op: str, path: Any, value: Any, default_permission: str) -> tuple[Any, Any]:
    ext_path = f"{FORGE_EXT_URN}:forge"
    if isinstance(path, str):
        lowered = path.lower()
        if lowered == "forge" or lowered == ext_path.lower():
            return ext_path, (None if op == "remove" else _forge_value(value, default_permission))
        if lowered == FORGE_EXT_URN.lower() and isinstance(value, dict):
            return ext_path, _forge_value(_ci(value, "forge"), default_permission)
        return path, value
    if isinstance(value, dict):
        value = dict(value)
        forge_raw = None
        found = False
        for k in list(value):
            if k.lower() == "forge":
                forge_raw, found = value.pop(k), True
            elif k.lower() == FORGE_EXT_URN.lower() and isinstance(value[k], dict):
                ext = value.pop(k)
                if any(ek.lower() == "forge" for ek in ext):
                    forge_raw, found = _ci(ext, "forge"), True
        if found:
            value[FORGE_EXT_URN] = {"forge": _forge_value(forge_raw, default_permission)}
    return path, value


def apply_patch(model: Any, model_type: type, body: dict[str, Any]) -> Any:
    patched = copy.deepcopy(model)
    op = _wrap(PatchOp[model_type].model_validate, body, scim_ctx=Context.RESOURCE_PATCH_REQUEST)
    _wrap(op.patch, patched)
    return patched
