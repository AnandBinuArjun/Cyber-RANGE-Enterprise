"""Unit tests for health/readiness endpoints, log redaction, and pagination bounds."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any

import pytest

from cyberrange_api.errors import ProblemException
from cyberrange_api.logging_utils import StructuredRedactedFormatter, redact_value
from cyberrange_api.schemas import decode_cursor, encode_cursor, validate_date_window


def test_health_and_readiness_expose_no_secrets(api_client: Any) -> None:
    health_resp = api_client.get("/api/v1/health")
    assert health_resp.status_code == 200
    body = health_resp.json()
    assert body["status"] == "ok"
    assert body["data_mode"] == "fixture"
    assert "X-Correlation-ID" in health_resp.headers
    assert "secret" not in json.dumps(body).lower()
    assert "password" not in json.dumps(body).lower()

    ready_resp = api_client.get("/api/v1/ready")
    assert ready_resp.status_code == 200
    ready_body = ready_resp.json()
    assert ready_body["status"] == "ready"
    assert ready_body["database_reachable"] is True


def test_structured_logger_redacts_secrets_and_bearer_tokens() -> None:
    raw = {
        "connector": "wazuh",
        "api_password": "super-secret-password",
        "nested": {"client_secret": "top-secret", "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"},
        "safe_field": "wazuh-agent-01",
    }
    redacted = redact_value(None, raw)
    assert redacted["api_password"] == "[REDACTED]"
    assert redacted["nested"]["client_secret"] == "[REDACTED]"
    assert redacted["nested"]["Authorization"] == "[REDACTED]"
    assert redacted["safe_field"] == "wazuh-agent-01"

    formatter = StructuredRedactedFormatter()
    record = logging.LogRecord(
        name="cyberrange.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=42,
        msg="Failed auth with header Bearer eyJhbGciOiJIUzI1NiJ9.secret.token",
        args=(),
        exc_info=None,
    )
    record.correlation_id = "corr-1234"
    record.context = {"token": "my-secret-token", "asset": "win01"}
    formatted = json.loads(formatter.format(record))
    assert "eyJhbGciOiJIUzI1NiJ9" not in formatted["message"]
    assert "Bearer [REDACTED]" in formatted["message"]
    assert formatted["context"]["token"] == "[REDACTED]"
    assert formatted["context"]["asset"] == "win01"
    assert formatted["correlation_id"] == "corr-1234"


def test_cursor_encoding_and_date_window_bounds() -> None:
    cursor = encode_cursor(50)
    assert decode_cursor(cursor) == 50
    assert decode_cursor(None) == 0

    with pytest.raises(ProblemException) as exc_info:
        decode_cursor("not-valid-base64-cursor!!!")
    assert exc_info.value.status == 422

    now = datetime.now(timezone.utc)
    validate_date_window(now - timedelta(days=30), now)

    with pytest.raises(ProblemException) as exc_rev:
        validate_date_window(now, now - timedelta(days=1))
    assert exc_rev.value.status == 422

    with pytest.raises(ProblemException) as exc_wide:
        validate_date_window(now - timedelta(days=120), now)
    assert exc_wide.value.status == 422
