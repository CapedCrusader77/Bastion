"""Structured logging.

Emits one JSON object per log line so logs stay machine readable while never
leaking secrets. A per-request ``request_id`` is attached through a context
variable set by the request-id middleware.
"""

from __future__ import annotations

import json
import logging
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

request_id_ctx: ContextVar[str] = ContextVar("request_id", default="-")

# Keys whose values must never reach the logs.
_REDACT_KEYS = {
    "api_key",
    "llm_api_key",
    "authorization",
    "scanner_api_token",
    "password",
    "secret",
    "token",
    "database_url",
}


class JsonFormatter(logging.Formatter):
    """Minimal JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": request_id_ctx.get(),
        }
        # Merge structured extras (anything passed via logger.info(..., extra={...}))
        for key, value in getattr(record, "__dict__", {}).items():
            if key in _REDACT_KEYS:
                payload[key] = "***"
            elif key in {"extra_fields", "fields"} and isinstance(value, dict):
                payload.update(
                    {
                        k: ("***" if k.lower() in _REDACT_KEYS else v)
                        for k, v in value.items()
                    }
                )
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Install the JSON formatter on the root logger (idempotent)."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())

    # Uvicorn access logs already carry useful info; keep them but reformat.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)
