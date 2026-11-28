"""Shared pytest fixtures for CyberRange Enterprise test suite.

NOTE: All test data in this file is explicitly labelled [FIXTURE] per AGENTS.md.
Uses a zero-socket in-process ASGI 3.0 request dispatcher (`InProcessASGITestClient`) so
every FastAPI route, middleware, exception handler, and dependency runs deterministically
inside the Windows restricted sandbox without calling `socket.socketpair()`.
"""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlsplit
from uuid import UUID, uuid4

from jose import jwt
import pytest
from sqlalchemy.engine import Engine

from cyberrange_api.config import Settings, _cached_settings, get_settings_sync
from cyberrange_api.database import SyncBackedAsyncSession, configure_database
from cyberrange_api.main import create_app
from cyberrange_api.models import Base, Lab, LabRole, Membership, User

FIXTURE_OIDC_TEST_KEY = "FIXTURE_ONLY_HS256_TEST_VERIFICATION_KEY_DO_NOT_USE_IN_PROD"
FIXTURE_ISSUER = "https://oidc.lab.example.test"
FIXTURE_AUDIENCE = "cyberrange-enterprise-api"


def run_coroutine_synchronously(coro: Any) -> Any:
    """Drive a pure in-memory coroutine to completion without an OS event loop socketpair."""
    try:
        coro.send(None)
    except StopIteration as stop:
        return stop.value
    raise RuntimeError("Coroutine yielded a pending future requiring an external I/O selector.")


class InProcessASGIResponse:
    def __init__(
        self, status_code: int, headers: dict[str, str], body_bytes: bytes
    ) -> None:
        self.status_code = status_code
        self.headers = headers
        self.content = body_bytes
        self.text = body_bytes.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class InProcessASGITestClient:
    """Dispatches HTTP requests directly through the FastAPI ASGI 3.0 app in-memory."""

    def __init__(self, app: Any) -> None:
        self._app = app

    @staticmethod
    def _encode_multipart(
        files: dict[str, tuple[str, bytes, str]],
        data: dict[str, str] | None,
    ) -> tuple[bytes, str]:
        boundary = "----CyberRangeTestBoundary7MA4YWxkTrZu0gW"
        parts: list[bytes] = []
        for field_name, val in (data or {}).items():
            parts.append(f"--{boundary}\r\n".encode("ascii"))
            parts.append(
                f'Content-Disposition: form-data; name="{field_name}"\r\n\r\n'.encode("utf-8")
            )
            parts.append(f"{val}\r\n".encode("utf-8"))
        for field_name, (filename, file_bytes, content_type) in files.items():
            parts.append(f"--{boundary}\r\n".encode("ascii"))
            parts.append(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode(
                    "utf-8"
                )
            )
            parts.append(f"Content-Type: {content_type}\r\n\r\n".encode("ascii"))
            parts.append(file_bytes + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode("ascii"))
        return b"".join(parts), f"multipart/form-data; boundary={boundary}"

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        files: dict[str, tuple[str, bytes, str]] | None = None,
        data: dict[str, str] | None = None,
    ) -> InProcessASGIResponse:
        parsed = urlsplit(url)
        raw_path = parsed.path or "/"
        query_bytes = parsed.query.encode("ascii")

        req_headers: dict[str, str] = {
            "host": "testserver",
            "user-agent": "cyberrange-inprocess-testclient/1.0",
        }
        if headers:
            for k, v in headers.items():
                req_headers[k.lower()] = v

        body_bytes = b""
        if files is not None:
            body_bytes, content_type = self._encode_multipart(files, data)
            req_headers["content-type"] = content_type
            req_headers["content-length"] = str(len(body_bytes))
        elif json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers["content-type"] = "application/json"
            req_headers["content-length"] = str(len(body_bytes))

        asgi_headers = [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in req_headers.items()
        ]

        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": unquote(raw_path),
            "raw_path": raw_path.encode("ascii"),
            "query_string": query_bytes,
            "root_path": "",
            "headers": asgi_headers,
            "client": ("127.0.0.1", 50000),
            "server": ("testserver", 80),
            "state": {},
        }

        request_sent = False
        status_code = 500
        resp_headers: dict[str, str] = {}
        resp_chunks: list[bytes] = []

        async def receive() -> dict[str, Any]:
            nonlocal request_sent
            if not request_sent:
                request_sent = True
                return {
                    "type": "http.request",
                    "body": body_bytes,
                    "more_body": False,
                }
            return {"type": "http.disconnect"}

        async def send(message: dict[str, Any]) -> None:
            nonlocal status_code
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                status_code = int(message.get("status", 500))
                for hk, hv in message.get("headers", []):
                    k_str = hk.decode("latin-1")
                    v_str = hv.decode("latin-1")
                    resp_headers[k_str] = v_str
                    resp_headers[k_str.lower()] = v_str
                    # Also populate standard Title-Case header key for convenience
                    title_key = "-".join(
                        part.upper() if part.lower() == "id" else part.capitalize()
                        for part in k_str.split("-")
                    )
                    resp_headers[title_key] = v_str
            elif msg_type == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    resp_chunks.append(chunk)

        run_coroutine_synchronously(self._app(scope, receive, send))
        return InProcessASGIResponse(status_code, resp_headers, b"".join(resp_chunks))

    def get(self, url: str, **kwargs: Any) -> InProcessASGIResponse:
        return self.request("GET", url, headers=kwargs.get("headers"))

    def post(self, url: str, **kwargs: Any) -> InProcessASGIResponse:
        return self.request(
            "POST",
            url,
            headers=kwargs.get("headers"),
            json_body=kwargs.get("json"),
            files=kwargs.get("files"),
            data=kwargs.get("data"),
        )

    def patch(self, url: str, **kwargs: Any) -> InProcessASGIResponse:
        return self.request(
            "PATCH",
            url,
            headers=kwargs.get("headers"),
            json_body=kwargs.get("json"),
        )


@pytest.fixture
def test_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Settings:
    db_file = tmp_path / "fixture_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("CYBERRANGE_ENV", "test")
    monkeypatch.setenv("CYBERRANGE_DATA_MODE", "fixture")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("OIDC_ISSUER", FIXTURE_ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", FIXTURE_AUDIENCE)
    monkeypatch.setenv("OIDC_ALGORITHMS", "HS256")
    monkeypatch.setenv("OIDC_VERIFY_KEY", FIXTURE_OIDC_TEST_KEY)
    monkeypatch.setenv("EMERGENCY_STOP_GLOBAL", "false")
    _cached_settings.cache_clear()
    return get_settings_sync()


@pytest.fixture
def db_session(test_settings: Settings) -> Generator[SyncBackedAsyncSession, None, None]:
    engine = configure_database(test_settings.database_url)
    assert isinstance(engine, Engine)
    Base.metadata.create_all(engine)
    from cyberrange_api import database as db_mod

    assert db_mod._sync_session_factory is not None
    raw_sess = db_mod._sync_session_factory()
    session = SyncBackedAsyncSession(raw_sess)
    try:
        yield session
    finally:
        raw_sess.close()
        engine.dispose()


@pytest.fixture
def make_oidc_token() -> Callable[..., str]:
    def _create_token(
        subject: str,
        expires_delta: timedelta = timedelta(minutes=15),
        issuer: str = FIXTURE_ISSUER,
        audience: str = FIXTURE_AUDIENCE,
        key: str = FIXTURE_OIDC_TEST_KEY,
    ) -> str:
        now = datetime.now(timezone.utc)
        claims = {
            "sub": subject,
            "iss": issuer,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + expires_delta).timestamp()),
        }
        return jwt.encode(claims, key, algorithm="HS256")

    return _create_token


@pytest.fixture
def seeded_labs(
    db_session: SyncBackedAsyncSession,
) -> dict[str, object]:
    """Seed two isolated labs (Lab A and Lab B) and role-specific synthetic users [FIXTURE]."""
    lab_a = Lab(
        id=UUID("11111111-1111-4111-8111-111111111111"),
        name="FIXTURE-Lab-Alpha",
        scope_json={
            "allowed_cidrs": ["10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
            "allowed_asset_ids": ["wazuh-agent-win01", "wazuh-agent-lnx01"],
            "allowed_cloud_accounts": ["aws:123456789012"],
            "allowed_connector_origins": ["https://10.77.20.10:55000"],
            "emergency_stop": False,
        },
        status="active",
    )
    lab_b = Lab(
        id=UUID("22222222-2222-4222-8222-222222222222"),
        name="FIXTURE-Lab-Beta",
        scope_json={
            "allowed_cidrs": ["10.77.40.0/24"],
            "allowed_asset_ids": ["wazuh-agent-beta01"],
            "allowed_cloud_accounts": [],
            "allowed_connector_origins": ["https://10.77.40.10:55000"],
            "emergency_stop": False,
        },
        status="active",
    )
    db_session.add_all([lab_a, lab_b])
    db_session._sync.flush()

    users: dict[str, User] = {}
    roles = [
        LabRole.VIEWER,
        LabRole.ANALYST,
        LabRole.RESPONDER,
        LabRole.APPROVER,
        LabRole.ADMIN,
        LabRole.AUDITOR,
    ]
    for role in roles:
        u = User(
            id=uuid4(),
            oidc_subject=f"fixture-{role.value}@lab.example.test",
            display_name=f"FIXTURE {role.value.title()} User",
        )
        users[role.value] = u
        db_session.add(u)

    outsider = User(
        id=uuid4(),
        oidc_subject="fixture-beta-analyst@lab.example.test",
        display_name="FIXTURE Beta Analyst",
    )
    users["beta_analyst"] = outsider
    db_session.add(outsider)
    db_session._sync.flush()

    for role in roles:
        db_session.add(
            Membership(lab_id=lab_a.id, user_id=users[role.value].id, role=role.value)
        )
    db_session.add(
        Membership(lab_id=lab_b.id, user_id=outsider.id, role=LabRole.ANALYST.value)
    )

    db_session._sync.commit()
    return {"lab_a": lab_a, "lab_b": lab_b, "users": users}


@pytest.fixture
def api_client(
    test_settings: Settings, db_session: SyncBackedAsyncSession
) -> InProcessASGITestClient:
    app = create_app()
    return InProcessASGITestClient(app)
