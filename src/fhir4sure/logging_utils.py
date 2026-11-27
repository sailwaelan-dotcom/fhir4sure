"""Kind-only structured JSON logging.

The formatter is allowlist-based: only explicitly permitted structured fields
are emitted. Free-form messages are never serialised, which makes it
impossible for an accidental ``logger.info(f"...{value}")`` call to leak PII
into stdout/stderr (ADR-0006 / hazard ``H-07``).
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

_ALLOWED_FIELDS = frozenset(
    {
        "event",
        "request_id",
        "kind",
        "code",
        "count",
        "duration_ms",
        "method",
        "path",
        "status",
        "policy_version",
        "engine_version",
        "outcome",
        "metric",
        "metric_value",
        "case_count",
        "failure_count",
    }
)


class KindOnlyJsonFormatter(logging.Formatter):
    """Serialise only allowlisted, non-PII fields as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "event": getattr(record, "event", "log"),
        }
        for field in _ALLOWED_FIELDS:
            if field == "event":
                continue
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_logging(level: int = logging.INFO, stream: Any | None = None) -> None:
    """Install the kind-only formatter on the root logger (idempotent)."""

    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(KindOnlyJsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)


def get_logger(name: str = "fhir4sure") -> logging.Logger:
    return logging.getLogger(name)


def log_event(logger: logging.Logger, event: str, **fields: Any) -> None:
    """Emit a structured event, dropping every field outside the allowlist."""

    safe: dict[str, Any] = {"event": event}
    for key, value in fields.items():
        if key in _ALLOWED_FIELDS:
            safe[key] = value
    logger.info("event", extra=safe)
