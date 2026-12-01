# SPDX-License-Identifier: GPL-3.0-or-later
"""Structured JSON logging and audit events.

Every state change performed by the bridge is emitted through :func:`audit` so that k3s log
collection receives one JSON object per change with full correlation context.
"""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
scim_operation_var: ContextVar[str | None] = ContextVar("scim_operation", default=None)

audit_logger = logging.getLogger("scim_bridge.audit")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "audit", None)
        if extra:
            data.update(extra)
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers[:] = []
        lg.propagate = True
    # httpx logs every request at INFO including URLs; keep it quieter.
    logging.getLogger("httpx").setLevel(logging.WARNING)


def audit(
    event: str, *, outcome: str = "success", level: int | None = None, **context: Any
) -> None:
    """Emit a single audit event.

    ``outcome`` is ``success``, ``skipped`` or ``failure``. ``None`` context values are dropped.
    """
    payload: dict[str, Any] = {
        "event": event,
        "outcome": outcome,
        "request_id": request_id_var.get(),
        "scim_operation": scim_operation_var.get(),
    }
    payload.update({k: v for k, v in context.items() if v is not None})
    if level is None:
        level = logging.ERROR if outcome == "failure" else logging.INFO
    audit_logger.log(level, event, extra={"audit": payload})
