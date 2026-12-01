# SPDX-License-Identifier: GPL-3.0-or-later
"""HTTP routes: SCIM 2.0 resources and health probes."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text

from .auth import require_bearer
from .scim import PATCH_SCHEMA, SCIM_MEDIA_TYPE, ScimError, list_response, service_provider_config
from .service import ScimService

health_router = APIRouter()
scim_router = APIRouter(dependencies=[Depends(require_bearer)])

MAX_COUNT = 200


def scim_json(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type=SCIM_MEDIA_TYPE)


def base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/") + request.app.state.settings.scim_base_path


async def get_service(request: Request) -> AsyncIterator[ScimService]:
    state = request.app.state
    async with state.sessionmaker() as session:
        yield ScimService(session, state.forgejo, state.settings, base_url(request))


async def read_json(request: Request) -> dict[str, Any]:
    try:
        body = json.loads(await request.body() or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ScimError(400, f"Invalid JSON body: {e}", "invalidSyntax") from e
    if not isinstance(body, dict):
        raise ScimError(400, "Request body must be a JSON object", "invalidSyntax")
    return body


def patch_body(body: dict[str, Any]) -> dict[str, Any]:
    schemas = body.get("schemas") or []
    if schemas and PATCH_SCHEMA not in schemas:
        raise ScimError(400, "PATCH body must use the PatchOp schema", "invalidSyntax")
    return body


async def mutate(request: Request, svc: ScimService, coro_fn, *args) -> Any:
    """Run a write operation serialized with the app-wide mutation lock and commit it."""
    async with request.app.state.mutation_lock:
        try:
            result = await coro_fn(*args)
            await svc.session.commit()
            return result
        except BaseException:
            await svc.session.rollback()
            raise


# ---- health ------------------------------------------------------------------------------


@health_router.get("/healthz", include_in_schema=False)
async def healthz() -> dict[str, str]:
    return {"status": "ok"}


@health_router.get("/readyz", include_in_schema=False)
async def readyz(request: Request) -> Response:
    try:
        async with request.app.state.sessionmaker() as session:
            await session.execute(text("SELECT 1"))
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"status": "unavailable", "detail": type(e).__name__}, status_code=503)
    return JSONResponse({"status": "ok"})


# ---- discovery ---------------------------------------------------------------------------


@scim_router.get("/ServiceProviderConfig")
async def get_spc(request: Request) -> JSONResponse:
    return scim_json(service_provider_config(base_url(request)))


# ---- users -------------------------------------------------------------------------------


@scim_router.get("/Users")
async def list_users(
    filter: str | None = None,  # noqa: A002 - SCIM parameter name
    startIndex: int = Query(1, ge=1),  # noqa: N803
    count: int = Query(100, ge=0),
    svc: ScimService = Depends(get_service),
) -> JSONResponse:
    resources, total = await svc.list_users(filter, startIndex, min(count, MAX_COUNT))
    return scim_json(list_response(resources, total, startIndex))


@scim_router.post("/Users")
async def create_user(request: Request, svc: ScimService = Depends(get_service)) -> JSONResponse:
    body = await read_json(request)
    res = await mutate(request, svc, svc.create_user, body)
    return scim_json(res, 201)


@scim_router.get("/Users/{scim_id}")
async def get_user(scim_id: str, svc: ScimService = Depends(get_service)) -> JSONResponse:
    return scim_json(await svc.get_user(scim_id))


@scim_router.put("/Users/{scim_id}")
async def replace_user(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> JSONResponse:
    body = await read_json(request)
    return scim_json(await mutate(request, svc, svc.replace_user, scim_id, body))


@scim_router.patch("/Users/{scim_id}")
async def patch_user(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> JSONResponse:
    body = patch_body(await read_json(request))
    return scim_json(await mutate(request, svc, svc.patch_user, scim_id, body))


@scim_router.delete("/Users/{scim_id}", status_code=204)
async def delete_user(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> Response:
    await mutate(request, svc, svc.delete_user, scim_id)
    return Response(status_code=204)


# ---- groups ------------------------------------------------------------------------------


@scim_router.get("/Groups")
async def list_groups(
    filter: str | None = None,  # noqa: A002
    startIndex: int = Query(1, ge=1),  # noqa: N803
    count: int = Query(100, ge=0),
    svc: ScimService = Depends(get_service),
) -> JSONResponse:
    resources, total = await svc.list_groups(filter, startIndex, min(count, MAX_COUNT))
    return scim_json(list_response(resources, total, startIndex))


@scim_router.post("/Groups")
async def create_group(request: Request, svc: ScimService = Depends(get_service)) -> JSONResponse:
    body = await read_json(request)
    return scim_json(await mutate(request, svc, svc.create_group, body), 201)


@scim_router.get("/Groups/{scim_id}")
async def get_group(scim_id: str, svc: ScimService = Depends(get_service)) -> JSONResponse:
    return scim_json(await svc.get_group(scim_id))


@scim_router.put("/Groups/{scim_id}")
async def replace_group(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> JSONResponse:
    body = await read_json(request)
    return scim_json(await mutate(request, svc, svc.replace_group, scim_id, body))


@scim_router.patch("/Groups/{scim_id}")
async def patch_group(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> JSONResponse:
    body = patch_body(await read_json(request))
    return scim_json(await mutate(request, svc, svc.patch_group, scim_id, body))


@scim_router.delete("/Groups/{scim_id}", status_code=204)
async def delete_group(
    scim_id: str, request: Request, svc: ScimService = Depends(get_service)
) -> Response:
    await mutate(request, svc, svc.delete_group, scim_id)
    return Response(status_code=204)
