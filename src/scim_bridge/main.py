# SPDX-License-Identifier: GPL-3.0-or-later
"""Application factory.

Run with: ``uvicorn scim_bridge.main:create_app --factory``
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from scim2_models import SCIMException

from . import __version__
from .api import health_router, scim_router
from .audit import configure_logging, request_id_var, scim_operation_var
from .config import Settings, get_settings
from .db import create_schema, make_engine, make_sessionmaker
from .forgejo import ForgejoClient, ForgejoError
from .scim import SCIM_MEDIA_TYPE, ScimError
from .service import ScimService

log = logging.getLogger("scim_bridge")


async def run_retry_pass(app: FastAPI) -> dict[str, int]:
    state = app.state
    async with state.mutation_lock, state.sessionmaker() as session:
        token = request_id_var.set(f"retry-{uuid.uuid4().hex[:12]}")
        op = scim_operation_var.set("retry-loop")
        try:
            svc = ScimService(session, state.forgejo, state.settings)
            stats = await svc.retry_pending()
            await session.commit()
            return stats
        except Exception:
            await session.rollback()
            raise
        finally:
            request_id_var.reset(token)
            scim_operation_var.reset(op)


async def _retry_loop(app: FastAPI, interval: int) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            stats = await run_retry_pass(app)
            if any(stats.values()):
                log.info("retry pass finished", extra={"audit": {"event": "retry.pass", **stats}})
        except Exception:
            log.exception("retry pass failed")


def create_app(
    settings: Settings | None = None, forgejo_transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    engine = make_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_create_schema:
            await create_schema(engine)
        if settings.forgejo_auth_source_id is None:
            log.warning(
                "FORGEJO_AUTH_SOURCE_ID is not set: existing Forgejo users cannot be checked "
                "for authentik management and new users are created as local accounts"
            )
        task = None
        if settings.retry_interval_seconds > 0:
            task = asyncio.create_task(_retry_loop(app, settings.retry_interval_seconds))
        try:
            yield
        finally:
            if task:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            await app.state.forgejo.aclose()
            await engine.dispose()

    app = FastAPI(
        title="authentik → Forgejo SCIM bridge",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.sessionmaker = make_sessionmaker(engine)
    app.state.forgejo = ForgejoClient(settings, transport=forgejo_transport)
    app.state.mutation_lock = asyncio.Lock()

    @app.middleware("http")
    async def correlation(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex
        t1 = request_id_var.set(rid[:128])
        t2 = scim_operation_var.set(f"{request.method} {request.url.path}")
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(t1)
            scim_operation_var.reset(t2)
        response.headers["X-Request-ID"] = rid[:128]
        return response

    @app.exception_handler(ScimError)
    async def _scim_error(_: Request, exc: ScimError) -> JSONResponse:
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
        return JSONResponse(
            exc.body(), status_code=exc.status, media_type=SCIM_MEDIA_TYPE, headers=headers
        )

    @app.exception_handler(SCIMException)
    async def _scim_lib_error(request: Request, exc: SCIMException) -> JSONResponse:
        return await _scim_error(request, ScimError.from_library(exc))

    @app.exception_handler(ForgejoError)
    async def _forgejo_error(_: Request, exc: ForgejoError) -> JSONResponse:
        log.error("forgejo error", extra={"audit": {"event": "forgejo.error", "error": str(exc)}})
        status = 409 if exc.status in (409, 422) else 502
        err = ScimError(status, str(exc), "uniqueness" if status == 409 else None)
        return JSONResponse(err.body(), status_code=status, media_type=SCIM_MEDIA_TYPE)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        err = ScimError(400, str(exc.errors()), "invalidValue")
        return JSONResponse(err.body(), status_code=400, media_type=SCIM_MEDIA_TYPE)

    app.include_router(health_router)
    app.include_router(scim_router, prefix=settings.scim_base_path)
    return app
