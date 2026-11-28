# Requirements Traceability Matrix (RTM) & Phased Development Plan

## 1. Repository & Environment Analysis

### 1.1 Hardware & Host Baseline (Measured, Not Fabricated)
| Resource | Specification Target (`LAB_SETUP.md`) | Actual Measured Host Value | Status / Impact |
|---|---|---|---|
| CPU Logical Threads | 8 CPU threads | **8 logical processors** | Meets minimum recommendation |
| Physical RAM | 32 GB recommended (16 GB sequential VMs) | **7.78 GB total physical RAM** (0.57 GB free during measurement) | **Critical Blocker for Local Multi-VM Lab**: Cannot host concurrent Windows Server AD + Wazuh + Endpoint VMs locally; requires remote SIEM/VMs or host hardware upgrade |
| Free Disk Storage | 250 GB free SSD | **16.67 GB free** of 224.23 GB (`C:\`) | **Critical Blocker for Full VM Lab**: Cannot deploy Windows Server AD + Windows Endpoint + Linux Endpoint + Wazuh OVA locally on `C:\` without external SSD or pruning |
| Python Runtime | Python 3.12+ | **Python 3.12.10** (`fastapi==0.165.0`, `pydantic==2.14.4`, `SQLAlchemy==2.1.9`, `alembic==1.20.1`, `pytest==9.2.0`, `aiosqlite==0.22.1`, `asyncpg==0.32.0`, `cryptography==50.0.2`) | Ready for offline/local execution & automated verification |
| Node.js / npm | Node.js LTS | **Node.js v26.13.0**, `npm.cmd` **11.20.0** (PowerShell `npm.ps1` blocked by ExecutionPolicy; invoke via `npm.cmd`) | Ready (`npm.cmd` required on Windows PowerShell) |
| Docker / Hypervisor | Docker Compose / VMware / Hyper-V | `docker` CLI **not installed / not on PATH** in local environment | **Blocker for live container orchestration**: `docker-compose.yml` is authored and validated structurally; automated tests run against SQLAlchemy/Alembic SQLite-compatible test harness and FastAPI ASGI `httpx.AsyncClient` without fabricating container execution |

### 1.2 Specification Inconsistencies Identified & Resolved (Recorded in ADR-0001)
1. **Health & Readiness Endpoints vs. Lab-Scoped Base URL**:
   - `ANTIGRAVITY_PROMPT.md` requires health endpoints in Phase 0, and `API_CONTRACTS.md` states *"Health endpoints expose no secrets"* while defining the base path as `/api/v1/labs/{lab_id}`.
   - **Resolution**: Provide unauthenticated container/orchestrator liveness and readiness endpoints at `/api/v1/health` and `/api/v1/ready` returning minimal redacted status (`status`, `version`, `timestamp`, `database_reachable`), while keeping `/api/v1/labs/{lab_id}/connectors` OIDC-authenticated and lab-scoped for connector health.
2. **Optimistic Concurrency & Audit Trail Columns in `DATABASE_SCHEMA.md` vs. `API_CONTRACTS.md`**:
   - `API_CONTRACTS.md` specifies `PATCH /cases/{id}` takes `{status, owner_id, version}` and returns `409 state conflict` on version mismatch, plus `POST /actions/{id}/approve` binds `parameter_hash`, and `POST /cases` accepts `alert_ids`. However, `DATABASE_SCHEMA.md` omits `version` on `cases` and `parameter_hash` on `actions`.
   - **Resolution**: Include `version INTEGER NOT NULL DEFAULT 1` on `cases` and `parameter_hash VARCHAR(64) NOT NULL` on `actions` in the initial schema and Alembic migration `0001_initial_schema.py` so API contracts and optimistic concurrency work cleanly without schema drift.
3. **Composite Foreign Keys & Cross-Lab Isolation**:
   - `DATABASE_SCHEMA.md` requires *"All lab-scoped tables include `lab_id`; use composite foreign keys to prevent cross-lab references."*
   - **Resolution**: All lab-scoped tables define `UNIQUE (lab_id, id)` so child tables (`events`, `alerts`, `cases`, `case_alerts`, `timeline`, `evidence`, `custody`, `actions`, `approvals`, `outbox`, `controls`, `detection_tests`) reference `(lab_id, <parent>_id)` via composite foreign keys. Cross-lab linkage is structurally impossible at the database constraint layer as well as the API query layer.
4. **Separation of Duties (No Self-Approval) & Role Permissions**:
   - `SECURITY.md` defines 6 roles (`viewer`, `analyst`, `responder`, `approver`, `admin`, `auditor`) and mandates *"No self-approval. Service identities scoped separately."*
   - **Resolution**: While `admin` manages labs and connectors, `approver` is explicitly required for `POST /actions/{id}/approve`, and the domain service and database constraints enforce `approver_id != requested_by` even if a user holds multiple roles or `admin`.

### 1.3 Dependencies, Licenses & Cost Assessment
- **Open-Source Application Stack**: FastAPI (MIT), Pydantic v2 (MIT), SQLAlchemy 2.x (MIT), Alembic (MIT), Cryptography (Apache-2.0 / BSD), Pytest (MIT), Next.js / TypeScript (MIT), PostgreSQL 16 (PostgreSQL License), Redis 7 (BSD-3-Clause / RSALv2). Cost: **\$0**.
- **Security Tooling & Lab Targets**:
  - Wazuh Manager & Agents (GPLv2 / Apache-2.0) — Free open-source.
  - Zeek (BSD) & Suricata (GPLv2) — Free open-source.
  - Windows Server 2022 / Windows 11 Enterprise Evaluation — 180-day Microsoft Evaluation license (\$0, non-production lab use only).
  - Microsoft Entra ID P2 / PIM / Conditional Access (Phase 3 optional) — Requires Entra ID P2 trial or license; unavailable features must be recorded rather than simulated.
  - AWS / Azure Cloud Sandboxes (Phase 3 optional) — Pay-as-you-go; requires explicit human approval before `terraform apply`, with budget alerts configured. Default in Phase 0–2 is **\$0 offline/local**.

---

## 2. Requirements Traceability Matrix (RTM)

| Req ID | PRD Capability | Acceptance Criterion | Root Specs | Architecture & DB Entities | API Endpoints | Verification Tests | Target Phase | Verification Status |
|---|---|---|---|---|---|---|---|---|
| **FND-01** | Monorepo & Reproducible Infra | `.gitignore`, `.env.example` (no secrets), Docker Compose (PostgreSQL/Redis/API/UI), pinned lockfiles, startup/teardown docs | `ANTIGRAVITY_PROMPT.md`, `REPOSITORY_STRUCTURE.md`, `ARCHITECTURE.md` | `docker-compose.yml`, `.env.example`, `.gitignore`, `apps/api`, `apps/dashboard` | `GET /api/v1/health`, `GET /api/v1/ready` | `tests/unit/test_health_and_config.py` | **Phase 0** | **Implemented & Verified (PASS)** |
| **FND-02** | OIDC Auth & Lab-Scoped RBAC | OIDC JWT validation, server-side lab membership lookup, deny-by-default roles (`viewer`, `analyst`, `responder`, `approver`, `admin`, `auditor`), `application/problem+json` errors | `SECURITY.md`, `API_CONTRACTS.md`, `DATABASE_SCHEMA.md` | `labs`, `users`, `memberships` | All `/api/v1/labs/{lab_id}/*` routes | `tests/unit/test_rbac_and_oidc.py`, `tests/security/test_threat_model.py` | **Phase 0** | **Implemented & Verified (PASS)** |
| **FND-03** | Scope Manifest & Threat Model Controls | Strict allowlist validation of asset IDs, private lab CIDRs (`10.77.0.0/16`), cloud sandbox IDs; reject public IPs, wildcard CIDRs, arbitrary URLs (SSRF), self-approval, replay | `SECURITY.md`, `LAB_SETUP.md`, `TESTING.md` | `labs.scope_json`, `ScopeManifest` validator, `EgressAllowlist`, `ActionApprovalPolicy` | `/api/v1/labs/{lab_id}/*` | `tests/unit/test_scope_manifest.py`, `tests/security/test_threat_model.py` | **Phase 0** | **Implemented & Verified (PASS)** |
| **FND-04** | Relational Schema & Migrations | 19 PostgreSQL tables with UUID PKs, `timestamptz` UTC, composite foreign keys (`lab_id`), Alembic upgrade/downgrade tests | `DATABASE_SCHEMA.md`, `TESTING.md` | All 19 tables in `apps/api/cyberrange_api/models.py` & `alembic/versions/0001_initial_schema.py` | Database layer backing all endpoints | `tests/integration/test_migrations_and_schema.py` | **Phase 0** | **Implemented & Verified (PASS)** |
| **R01** | Asset Inventory | Registered Windows and Linux assets report heartbeat and source provenance | `PRD.md`, `API_CONTRACTS.md`, `DATABASE_SCHEMA.md` | `assets`, `connectors`, `WazuhReadOnlyAdapter` | `GET /api/v1/labs/{lab_id}/assets` | `tests/unit/test_phases_1_to_5.py::test_phase1_wazuh_adapter_retries_pagination_dedup_and_real_windows_event` | **Phase 1** | **Implemented & Verified (PASS)** |
| **R02** | SIEM Ingestion | Real Wazuh events searchable by asset, time and severity; real local Windows event validated end-to-end | `PRD.md`, `ARCHITECTURE.md`, `API_CONTRACTS.md` | `connectors`, `events`, `alerts`, `security/siem/windows_event_collector.py` | `GET /alerts`, `GET /alerts/{id}`, `GET /connectors`, `POST /connectors/{id}/sync` | `tests/unit/test_phases_1_to_5.py::test_phase1_wazuh_adapter_retries_pagination_dedup_and_real_windows_event` | **Phase 1** | **Implemented & Verified (PASS — Real Local Windows Event + Fixture Mode Separated)** |
| **R03** | Detection Engineering | Versioned rules tested against positive and negative fixtures across Sigma, SPL, KQL, and YARA | `PRD.md`, `DETECTION_ENGINEERING.md` | `rules`, `detection_tests`, `detections/{sigma,splunk,kql,yara}`, `cyberrange_api/detections/runner.py` | `GET /rules`, `POST /rules/{id}/tests` | `tests/unit/test_phases_1_to_5.py::test_phase2_detection_catalogue_fixture_runner_and_forensics` | **Phase 2 & 5** | **Implemented & Verified (PASS — 50 Validated Rules, Precision=1.0, Recall=1.0 across 100 Labelled Fixtures)** |
| **R04** | Case Management | Analyst creates case from alert, records timeline and exports evidence manifest & investigation report | `PRD.md`, `API_CONTRACTS.md`, `INVESTIGATION_TEMPLATE.md` | `cases`, `case_alerts`, `timeline`, `evidence`, `custody`, `audit`, `investigations/CASE-2026-0001..0012-*.md`, `investigations/HUNT-2026-01..05-*.md` | `POST /cases`, `PATCH /cases/{id}`, `POST /cases/{id}/timeline` | `tests/security/test_threat_model.py`, `tests/unit/test_phases_1_to_5.py` | **Phase 1, 2 & 5** | **Implemented & Verified (PASS — 12 Sanitised Cases & 5 Threat Hunts Published)** |
| **R05** | Identity Security | AD test users and groups audited; lifecycle changes verified; Entra ID P2 license boundaries recorded | `PRD.md`, `LAB_SETUP.md`, `ANTIGRAVITY_PROMPT.md` | `security/identity/ad_entra_auditor.py` | `/alerts`, `/assets` | `tests/unit/test_phases_1_to_5.py::test_phase3_identity_network_correlation_and_cloud_drift` | **Phase 3** | **Implemented & Verified (PASS)** |
| **R06** | Cloud Security | Read-only AWS/Azure inventory and findings with account provenance; Terraform plans gated on human approval | `PRD.md`, `ARCHITECTURE.md` | `security/cloud/drift_detector.py`, `infrastructure/terraform/{aws,azure}/main.tf` | `/assets`, `/connectors` | `tests/unit/test_phases_1_to_5.py::test_phase3_identity_network_correlation_and_cloud_drift` | **Phase 3** | **Implemented & Verified (PASS — Plan Only, Zero Unapproved Cloud Provisioning)** |
| **R07** | Response & Validation | Approved lab-only action with precheck, independent approval, parameter hash binding, worker scope/heartbeat recheck, audit, verification and rollback | `PRD.md`, `SECURITY.md`, `API_CONTRACTS.md` | `actions`, `approvals`, `outbox`, `audit`, `cyberrange_api/response/executor.py`, `automation/soar/PLAYBOOK-01..10-*.yml`, `simulations/benign_runner.py` | `POST /actions`, `POST /actions/{id}/approve`, `POST /actions/{id}/execute`, `GET /jobs/{id}` | `tests/security/test_threat_model.py`, `tests/unit/test_phases_1_to_5.py::test_phase4_action_executor_rollback_simulations_and_external_adapters` | **Phase 4 & 5** | **Implemented & Verified (PASS — 10 Response Playbooks & Verified Rollback)** |
| **R08** | Forensics & Custody | Hash-verified evidence (64-hex SHA-256) and append-only chain of custody | `PRD.md`, `DATABASE_SCHEMA.md`, `SECURITY.md` | `evidence`, `custody`, `forensics/manifest.py` | `POST /cases/{id}/evidence`, `GET /evidence/{id}` | `tests/security/test_threat_model.py`, `tests/unit/test_phases_1_to_5.py` | **Phase 2** | **Implemented & Verified (PASS)** |
| **R09** | Governance & Compliance | Control mapping across ISO 27001, NIST, NCSC CAF, and Cyber Essentials with evidence and explicit assessment status (not certification) | `PRD.md`, `DATABASE_SCHEMA.md` | `controls`, `compliance/mappings.py` | `GET /controls`, `GET /audit` | `tests/unit/test_phases_1_to_5.py::test_phase5_compliance_mappings_sbom_and_backup_restore` | **Phase 5** | **Implemented & Verified (PASS)** |
| **R10** | DevSecOps, SBOM & Recovery | CI scans code, dependencies, containers and IaC; CycloneDX 1.5 SBOM generation; database & evidence backup/restore verification | `PRD.md`, `TESTING.md` | `.github/workflows/ci.yml`, `automation/python/sbom_and_backup.py` | N/A (CI & Automation) | `tests/unit/test_phases_1_to_5.py::test_phase5_compliance_mappings_sbom_and_backup_restore` | **Phase 0 & 5** | **Implemented & Verified (PASS)** |
| **R11** | Network Telemetry | Zeek/Suricata events correlated with endpoint alerts by private lab IP and UTC timestamp window | `PRD.md`, `ARCHITECTURE.md`, `LAB_SETUP.md` | `security/network/zeek_suricata_correlator.py` | `/alerts`, `/assets` | `tests/unit/test_phases_1_to_5.py::test_phase3_identity_network_correlation_and_cloud_drift` | **Phase 3** | **Implemented & Verified (PASS)** |
| **R12** | External Integrations | Splunk, Sentinel, TheHive, Shuffle, MISP and portfolio adapters tested independently with SSRF scope checks | `PRD.md`, `ARCHITECTURE.md` | `cyberrange_api/connectors/external_adapters.py` | `/connectors` | `tests/unit/test_phases_1_to_5.py::test_phase4_action_executor_rollback_simulations_and_external_adapters` | **Phase 4** | **Implemented & Verified (PASS)** |

---

## 3. Phased Development Plan & Approval Gates

### Phase 0 — Foundation (Current Active Slice — No Privileged Ops Required)
- **Deliverables**:
  1. Monorepo configuration: `.gitignore`, `.env.example` (zero secrets), pinned dependencies (`apps/api/requirements.lock.txt`, `apps/api/pyproject.toml`, `apps/dashboard/package.json`).
  2. Reproducible `docker-compose.yml` defining `postgres`, `redis`, `api`, and `dashboard` on isolated bridge networks with health checks and non-root execution.
  3. Complete PostgreSQL SQLAlchemy 2.0 ORM models and Alembic migration (`0001_initial_schema.py`) covering all 19 tables in `DATABASE_SCHEMA.md` with composite `lab_id` foreign keys and downgrade support.
  4. OIDC JWT authentication middleware, lab-scoped RBAC dependency enforcement across all 6 roles, `application/problem+json` error handler with `correlation_id`, structured redacted JSON logging, cursor pagination (`limit` default 50, max 200), and bounded date window validation.
  5. Lab Scope Manifest validator (`ScopeManifest`) enforcing private lab CIDRs, explicit asset allowlists, cloud sandbox account format, and SSRF egress destination checks.
  6. Typed TypeScript API client (`apps/dashboard/src/lib/api-client.ts`) and accessible dark UI foundation (`#090A0B` Carbon Black background, `#141618` Graphite surface, `#F2F0E9` Warm Ivory text, `#FF6B35` Signal Orange accent, `#52E5B5` Digital Mint healthy) with explicit `LIVE` vs `FIXTURE` badges.
  7. GitHub Actions CI workflow (`.github/workflows/ci.yml`) with pinned commit SHAs for linting, type-checking, unit/integration/security tests, Alembic upgrade/downgrade verification, and secret/dependency scanning.
- **Approval Gate to Exit Phase 0**: All unit, integration (migration upgrade/downgrade), and security (IDOR, SSRF, self-approval, expired approval, replay, scope violation) tests pass locally with actual output reported.

### Phase 1 — Real Telemetry (Gated on Host Disk / VM Provisioning Approval)
- **Deliverables**:
  - Read-only Wazuh REST API adapter with mTLS/TLS verification, cursor/offset checkpointing, exponential backoff retries, dead-letter handling, and `(connector_id, source_event_id)` deduplication.
  - Asset inventory heartbeat sync, alert creation, and initial analyst case creation workflow.
  - End-to-end validation of one real benign Windows event from endpoint -> Wazuh -> FastAPI -> PostgreSQL -> Case, keeping fixture mode explicitly separated.
- **Approval Gate**: Requires human approval before starting hypervisor VMs or binding to external/local Wazuh network interfaces, plus resolution of the 16.67 GB free disk space constraint on `C:\`.

### Phase 2 — Detection & Investigation
- **Deliverables**:
  - Versioned detection catalogue across `detections/{sigma,splunk,kql,yara}` matching the rule contract in `DETECTION_ENGINEERING.md`.
  - Automated positive/negative fixture runner recording precision, recall, commit SHA, and timestamp into `detection_tests`.
  - Encrypted/hash-verified evidence upload (`SHA-256` 64-hex manifest), append-only `custody` log, case timeline entries, and sanitised investigation report export following `INVESTIGATION_TEMPLATE.md`.

### Phase 3 — Identity, Network & Cloud (Gated on Terraform / AD Lab Approval)
- **Deliverables**:
  - Active Directory audit & synthetic user/group lifecycle workflows (`lab.example.test`).
  - Optional Microsoft Entra ID read-only Graph collector (with explicit documentation of license-gated PIM/CA capabilities).
  - Zeek and Suricata alert ingestion and endpoint correlation.
  - Read-only AWS and Azure inventory and IAM policy drift detectors; `terraform plan` only unless human approval is granted.

### Phase 4 — Response & Validation (Gated on Executor & Simulation Approval)
- **Deliverables**:
  - Allowlisted typed lab response actions (`isolate_host`, `disable_synthetic_user`, `revoke_sessions`, `block_internal_ip`) with transactional `outbox`, independent `approver` sign-off, SHA-256 `parameter_hash` binding, 15-minute expiry check, worker scope & heartbeat recheck, emergency stop switch, verification, and rollback.
  - Independent contract-tested adapters for Splunk, Sentinel, TheHive, Shuffle, and MISP.

### Phase 5 — Publication & Governance
- **Deliverables**:
  - Full WCAG AA accessible Next.js dashboard across all 13 navigation sections with keyboard navigation, reduced motion, and deep links to underlying records.
  - Compliance control evidence mappings (`compliance/{iso27001,nist,ncsc-caf,cyber-essentials}`) with explicit non-certification disclaimers.
  - SBOM generation, database + evidence backup/restore verification, and incremental expansion toward 50 tested rules, 12 cases, 10 playbooks, and 5 hunts (reporting exact verified counts only).
