# SPDX-License-Identifier: GPL-3.0-or-later
"""Bearer-token authentication for SCIM endpoints."""

from __future__ import annotations

import hmac

from fastapi import Request

from .scim import ScimError


async def require_bearer(request: Request) -> None:
    expected: str = request.app.state.settings.scim_bearer_token
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(
        token.strip().encode(), expected.encode()
    ):
        raise ScimError(401, "Missing or invalid bearer token")
