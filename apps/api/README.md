# apps/api — CyberRange Enterprise FastAPI Service

Implements the REST API v1 (`/api/v1/health`, `/api/v1/ready`, and `/api/v1/labs/{lab_id}/*`) in accordance with [API_CONTRACTS.md](../../API_CONTRACTS.md), [DATABASE_SCHEMA.md](../../DATABASE_SCHEMA.md), and [SECURITY.md](../../SECURITY.md).

## Package Structure

| File | Responsibility |
|---|---|
| `cyberrange_api/main.py` | FastAPI application factory, health/readiness endpoints, lab-scoped CRUD and workflow routes, and exception handlers |
| `cyberrange_api/config.py` | Typed `pydantic-settings` configuration with offline-first defaults (`CYBERRANGE_DATA_MODE=fixture`) |
| `cyberrange_api/database.py` | SQLAlchemy async/sync engine setup, session lifecycle, and SQLite/PostgreSQL compatibility |
| `cyberrange_api/models.py` | All 19 relational tables from `DATABASE_SCHEMA.md` with UUID primary keys, UTC `timestamptz`, and composite `lab_id` foreign keys |
| `cyberrange_api/schemas.py` | Strict Pydantic v2 request/response schemas and bounded cursor pagination models |
| `cyberrange_api/auth.py` | OIDC Bearer JWT verification (`iss`, `aud`, `exp`, `sub`) and server-side lab-scoped RBAC across `viewer`, `analyst`, `responder`, `approver`, `admin`, and `auditor` |
| `cyberrange_api/scope.py` | `ScopeManifest` validator (RFC 1918 private lab CIDRs only, explicit asset allowlist, cloud sandbox account format, SSRF egress URL enforcement, and canonical SHA-256 `parameter_hash`) |
| `cyberrange_api/errors.py` | RFC 9457 `application/problem+json` error responses with `correlation_id` |
| `cyberrange_api/logging_utils.py` | Single-line UTC JSON formatter with recursive secret and Bearer token redaction |
| `cyberrange_api/connectors/wazuh.py` | Read-only Wazuh REST adapter with TLS verification, cursor checkpointing, and event deduplication |
| `cyberrange_api/connectors/external_adapters.py` | Read-only contract adapters for `shielddesk`, `cloudsentinel`, `identitysentinel`, and `sentinel-iot` |
| `cyberrange_api/detections/runner.py` | Automated Sigma selector evaluator and positive/negative fixture test runner |
| `cyberrange_api/response/executor.py` | Allowlisted SOAR response executor (`isolate_host`, `disable_synthetic_user`, `revoke_sessions`, `block_internal_ip`, `restore_snapshot`) with dual-control approval and rollback |
| `alembic/versions/0001_initial_schema.py` | Initial 19-table database migration with verified upgrade and downgrade support |

## Running Locally

```powershell
# Seed local SQLite database
python automation/python/seed_local_lab.py

# Start FastAPI server on http://127.0.0.1:8000/api/v1
python automation/python/run_local_api_server.py
```

## Testing

```powershell
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/unit tests/integration tests/security tests/e2e -v
```
