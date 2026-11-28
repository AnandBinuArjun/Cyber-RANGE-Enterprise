# ADR 0001: Phase 0 Foundation Architecture, Security Controls, and Specification Alignment

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Principal Cybersecurity Engineer / Platform Architect
- **Phase**: Phase 0 — Foundation

## Context

Before writing application code, we audited all 14 root Markdown specifications (`AGENTS.md`, `ANTIGRAVITY_PROMPT.md`, `API_CONTRACTS.md`, `ARCHITECTURE.md`, `DATABASE_SCHEMA.md`, `DESIGN.md`, `DETECTION_ENGINEERING.md`, `INVESTIGATION_TEMPLATE.md`, `LAB_SETUP.md`, `PRD.md`, `README.md`, `REPOSITORY_STRUCTURE.md`, `SECURITY.md`, `TESTING.md`) and inspected the local Windows execution environment.

We observed the following environmental constraints and minor specification gaps that require explicit architectural decisions:
1. **Local Host Environment**:
   - Python 3.12.10 is installed with `fastapi==0.165.0`, `pydantic==2.14.4`, `SQLAlchemy==2.1.9`, `alembic==1.20.1`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `httpx==0.28.1`, `cryptography==50.0.2`, `aiosqlite==0.22.1`, and `asyncpg==0.32.0`.
   - Node.js v26.13.0 and `npm.cmd` 11.20.0 are installed (PowerShell script execution policy blocks `npm.ps1`, so `npm.cmd` must be invoked).
   - `docker` is not installed on the local host PATH, physical RAM is **7.78 GB** (0.57 GB available), and free disk space on `C:\` is **16.67 GB** (below the 32 GB RAM / 250 GB SSD recommendation in `LAB_SETUP.md` for full local VM deployment).
2. **Specification Alignment Needs**:
   - `ANTIGRAVITY_PROMPT.md` requires health endpoints in Phase 0 and `API_CONTRACTS.md` states *"Health endpoints expose no secrets"*, while all resource routes live under `/api/v1/labs/{lab_id}`.
   - `API_CONTRACTS.md` requires `version` on `PATCH /cases/{id}` (returning `409 Conflict` on mismatch) and `parameter_hash` on `POST /actions/{id}/approve`, whereas the summary table in `DATABASE_SCHEMA.md` omits `cases.version` and `actions.parameter_hash`.
   - `DATABASE_SCHEMA.md` mandates composite foreign keys including `lab_id` on every lab-scoped table to prevent cross-lab references at the relational layer.
   - `SECURITY.md` mandates OIDC authentication, short-lived sessions, server-side lab membership checks, no self-approval on response actions, fixed egress destinations (SSRF prevention), and default-deny lab scope manifests.

## Decisions

### 1. Database Portability for Offline CI while Preserving Strict PostgreSQL Semantics
- Production and Docker Compose deployments target **PostgreSQL 16** (`postgresql+asyncpg` / `postgresql+psycopg`) with native UUID, JSONB, and `TIMESTAMPTZ` (UTC) types.
- Because `docker` is unavailable on the current machine and `AGENTS.md` strictly forbids fabricating test runs, our SQLAlchemy 2.0 ORM models and Alembic migration `0001_initial_schema.py` use portable dialect-aware types (`Uuid`, `DateTime(timezone=True)`, `JSON`) and enable SQLite `PRAGMA foreign_keys=ON` during local automated tests. This allows Alembic `upgrade head` and `downgrade base` as well as composite foreign key constraint verification to execute genuinely in our local pytest suite without Docker.

### 2. Composite Foreign Keys for Hard Multi-Lab Isolation
- Every lab-scoped parent table (`assets`, `connectors`, `events`, `rules`, `alerts`, `cases`, `evidence`, `actions`) defines a composite unique constraint `UNIQUE (lab_id, id)`.
- Every lab-scoped child table references `(lab_id, <parent>_id)` via a composite `ForeignKeyConstraint(['lab_id', '<parent>_id'], ['<parent>.lab_id', '<parent>.id'])`.
- Any attempt to link an alert, case, evidence artefact, or approval across two different labs fails both at the FastAPI lab-scoped repository layer (`404 Not Found` to avoid cross-tenant enumeration, per `API_CONTRACTS.md` *"404 inaccessible resource"*) and at the relational database constraint layer (`IntegrityError`).

### 3. Schema Additions for API Contract Fidelity
- Added `version: int` (default `1`, non-nullable) to `cases` to enforce optimistic concurrency on `PATCH /api/v1/labs/{lab_id}/cases/{case_id}` (`409 Conflict` on stale version).
- Added `parameter_hash: str` (64 lowercase hex SHA-256 of canonical JSON parameters) to `actions` so `POST /api/v1/labs/{lab_id}/actions/{action_id}/approve` cryptographically verifies that the approver is authorising the exact parameters requested by the responder.

### 4. OIDC Verification & Lab-Scoped RBAC Matrix
- Authentication uses Bearer JWT tokens validated against configurable OIDC issuer (`OIDC_ISSUER`), audience (`OIDC_AUDIENCE`), and JWKS/signing keys (`OIDC_VERIFY_KEY` / RS256 or HS256 test fixture key explicitly labelled for unit tests).
- No anonymous or ambient access is permitted on `/api/v1/labs/{lab_id}/*`.
- Role matrix enforced per endpoint:
  - `viewer`: `GET /assets`, `GET /alerts`, `GET /alerts/{id}`, `GET /rules`, `GET /connectors`, `GET /controls`
  - `analyst`: All `viewer` permissions + `POST /cases`, `PATCH /cases/{id}`, `POST /cases/{id}/timeline`, `POST /cases/{id}/evidence`, `GET /evidence/{id}`, `POST /rules/{id}/tests`
  - `responder`: `viewer` permissions + `POST /actions`, `POST /actions/{id}/execute`
  - `approver`: `viewer` permissions + `POST /actions/{id}/approve` (subject to strict `approver_id != requested_by` check)
  - `auditor`: `viewer` permissions + `GET /evidence/{id}`, `GET /audit`
  - `admin`: `viewer` permissions + `POST /connectors/{id}/sync` and lab configuration management (cannot bypass `approver_id != requested_by` self-approval prohibition).

### 5. Scope Manifest & Egress Allowlist (Default Deny)
- Every lab record holds a validated `scope_json` conforming to `ScopeManifest`:
  - `allowed_cidrs`: Only RFC 1918 / RFC 6598 private lab subnets (default `10.77.10.0/24`, `10.77.20.0/24`, `10.77.30.0/24` per `LAB_SETUP.md`); public CIDRs, `0.0.0.0/0`, `::/0`, and loopback/link-local escapes are rejected.
  - `allowed_asset_ids`: Explicit allowlist of registered lab asset external IDs/UUIDs.
  - `allowed_cloud_accounts`: Explicit sandbox account IDs (optional, default empty).
  - `allowed_connector_origins`: Fixed HTTPS origins within the lab monitoring network; arbitrary URLs, raw IP redirects, and metadata service endpoints (`169.254.169.254`) are blocked to prevent SSRF.
  - `emergency_stop`: Boolean flag; when `true`, all action requests, approvals, and executions immediately fail closed (`409 Conflict` / `503 Service Unavailable`).

## Consequences
- **Positive**: Phase 0 can be 100% implemented, migrated, and security-tested locally today with real pytest execution while remaining bit-for-bit ready for Docker Compose PostgreSQL/Redis orchestration.
- **Negative / Risks**: Full multi-VM lab execution (Phase 1+ Wazuh + Windows Server AD + Endpoints) remains blocked on local disk capacity (16.67 GB free vs 250 GB required) and Docker/Hypervisor installation. These blockers are transparently reported to the user.
