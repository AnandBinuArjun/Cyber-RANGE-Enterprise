"""Local HTTP launcher for CyberRange Enterprise FastAPI REST API v1 on 127.0.0.1:8000.

Dispatches incoming HTTP requests to the FastAPI ASGI application (`cyberrange_api.main:app`)
connected to `cyberrange_local.db` (seeded with 50 tested rules, 12 cases, 10 playbooks, 5 hunts).
Uses Python's standard `http.server.ThreadingHTTPServer` + `InProcessASGITestClient` so it runs
reliably on Windows both inside and outside restricted sandboxes without needing ProactorEventLoop socketpair.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
API_DIR = REPO_ROOT / "apps" / "api"
for p in (str(REPO_ROOT), str(API_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

db_path = REPO_ROOT / "cyberrange_local.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
os.environ.setdefault("CYBERRANGE_DATA_MODE", "fixture")
os.environ.setdefault("OIDC_ISSUER", "https://oidc.lab.example.test")
os.environ.setdefault("OIDC_AUDIENCE", "cyberrange-enterprise-api")
os.environ.setdefault("OIDC_ALGORITHMS", "HS256")
os.environ.setdefault(
    "OIDC_VERIFY_KEY", "FIXTURE_ONLY_HS256_TEST_VERIFICATION_KEY_DO_NOT_USE_IN_PROD"
)

from cyberrange_api.config import _cached_settings
from cyberrange_api.database import configure_database
from cyberrange_api.main import create_app
from tests.conftest import InProcessASGITestClient

_cached_settings.cache_clear()
configure_database(os.environ["DATABASE_URL"])
_asgi_client = InProcessASGITestClient(create_app())


class FastAPIBridgeHandler(BaseHTTPRequestHandler):
    def _dispatch(self, method: str) -> None:
        content_len = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_len) if content_len > 0 else b""
        hdrs = {k: v for k, v in self.headers.items()}
        import json

        json_payload = None
        if raw_body and "application/json" in self.headers.get("Content-Type", ""):
            try:
                json_payload = json.loads(raw_body.decode("utf-8"))
            except Exception:
                json_payload = None

        resp = _asgi_client.request(
            method,
            self.path,
            headers=hdrs,
            json_body=json_payload,
        )
        self.send_response(resp.status_code)
        sent_keys: set[str] = set()
        for hk, hv in resp.headers.items():
            low = hk.lower()
            if low in sent_keys or low in ("content-length", "transfer-encoding", "date", "server"):
                continue
            sent_keys.add(low)
            self.send_header(hk, hv)
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1:3000")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Correlation-ID")
        self.send_header("Content-Length", str(len(resp.content)))
        self.end_headers()
        self.wfile.write(resp.content)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1:3000")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key, X-Correlation-ID")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        return


def main() -> None:
    port = int(os.environ.get("API_PORT", "8000"))
    server = ThreadingHTTPServer(("127.0.0.1", port), FastAPIBridgeHandler)
    print(f"CyberRange Enterprise FastAPI server listening on http://127.0.0.1:{port}/api/v1")
    server.serve_forever()


if __name__ == "__main__":
    main()
