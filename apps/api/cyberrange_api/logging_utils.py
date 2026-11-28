"""Structured UTC JSON logging with recursive secret redaction."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

SENSITIVE_KEY_PATTERN = re.compile(
    r"(secret|password|token|authorization|cookie|api_key|apikey|private_key|client_secret)",
    re.IGNORECASE,
)
BEARER_VALUE_PATTERN = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)

REDACTED_PLACEHOLDER = "[REDACTED]"


def redact_value(key: str | None, value: Any) -> Any:
    """Recursively redact sensitive keys and Bearer tokens from structured data."""
    if key and SENSITIVE_KEY_PATTERN.search(key):
        return REDACTED_PLACEHOLDER
    if isinstance(value, dict):
        return {str(k): redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(key, item) for item in value]
    if isinstance(value, str):
        return BEARER_VALUE_PATTERN.sub(f"Bearer {REDACTED_PLACEHOLDER}", value)
    return value


class StructuredRedactedFormatter(logging.Formatter):
    """Formats log records as single-line UTC JSON with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": BEARER_VALUE_PATTERN.sub(
                f"Bearer {REDACTED_PLACEHOLDER}", record.getMessage()
            ),
        }
        correlation_id = getattr(record, "correlation_id", None)
        if correlation_id:
            payload["correlation_id"] = correlation_id
        extra_context = getattr(record, "context", None)
        if isinstance(extra_context, dict):
            payload["context"] = redact_value(None, extra_context)
        return json.dumps(payload, sort_keys=True)
