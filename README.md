# CyberRange Enterprise

**Security Operations · Detection · Response · Engineering**

An authorised, local-first security operations and validation lab. It combines a typed FastAPI REST API, a versioned detection catalogue, forensic evidence handling, approval-gated response workflows, compliance mappings, and an accessible 13-view SOC dashboard.

> **Scope notice.** This is a portfolio and validation lab, not a production MDR service. It has no compliance certification and makes no production-readiness claim. Read [Release Status & Known Limitations](docs/RELEASE_STATUS.md) before relying on any capability.

---

## Architecture Overview

CyberRange Enterprise separates **control plane**, **data/telemetry ingestion**, **detection evaluation**, **approval-gated response**, and **presentation** into isolated, auditable layers:

```text
+--------------------------+        REST API v1 (/api/v1)        +----------------------------------+
|  SOC Dashboard (:3000)   | <---------------------------------> |  FastAPI Service (:8000)         |
|  - 13 Dedicated Views    |     OIDC Bearer + Lab-Scoped RBAC   |  - OIDC JWT + 6-Role RBAC        |
|  - LIVE / [FIXTURE] Mode |                                     |  - ScopeManifest + SSRF Guard    |
|  - Carbon Black & Orange |                                     |  - RFC 9457 Problem Responses    |
+--------------------------+                                     +----------------+-----------------+
                                                                                  |
                       +----------------------------------------------------------+
                       |                                                          |
                       v                                                          v
        +--------------+---------------+                           +--------------+---------------+
        |  PostgreSQL / SQLite (19     |                           |  Security Modules & Lab      |
        |  Tables, Alembic Migrations) |                           |  - 50 Sigma + SPL/KQL Rules  |
        |  - Assets, Alerts, Cases     |                           |  - 100 Labelled Fixtures     |
        |  - Evidence, Custody, Audits |                           |  - 10 Allowlisted Playbooks  |
        +------------------------------+                           |  - Forensics & SBOM Tools    |
                                                                   +------------------------------+
```

See [Architecture Diagrams](docs/ARCHITECTURE_DIAGRAMS.md) and [ARCHITECTURE.md](ARCHITECTURE.md) for sequence, data-model, and pipeline diagrams.

---

## Capabilities

| Area | What is implemented | Evidence |
|---|---|---|
| **Platform & API** | FastAPI REST API v1 (`/api/v1/health`, `/api/v1/ready`, `/api/v1/labs/{lab_id}/*`), OIDC bearer validation, six-role lab-scoped RBAC, RFC 9457 `application/problem+json` errors, redacted UTC JSON logging | [apps/api/](apps/api/README.md), `tests/unit/`, `tests/security/` |
| **Data & Migrations** | 19-table relational schema, composite `lab_id` foreign keys, Alembic migration (`0001_initial_schema.py`) with verified upgrade/downgrade | `apps/api/cyberrange_api/models.py`, [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md), `tests/integration/` |
| **Detection Engineering** | 50 Sigma rules with SPL and KQL translations, 100 labelled positive/negative fixtures, 1 YARA fixture, automated rule runner | [detections/](detections/sigma/README.md), `tests/unit/test_phases_1_to_5.py` |
| **Investigation & Forensics** | 12 sanitised case reports, 5 threat hunting reports, SHA-256 evidence manifests, append-only chain of custody | [investigations/](investigations/README.md), [forensics/](forensics/README.md) |
| **Approval-Gated Response** | Allowlisted actions (`isolate_host`, `disable_synthetic_user`, `revoke_sessions`, `block_internal_ip`, `restore_snapshot`), independent approval, SHA-256 `parameter_hash` binding, worker re-check, rollback | `apps/api/cyberrange_api/response/`, [automation/soar/](automation/soar/README.md) |
| **Governance & Supply Chain** | Control-to-evidence mappings (ISO 27001, NIST, NCSC CAF, Cyber Essentials — engineering mappings, not certification), CycloneDX 1.5 SBOM | `compliance/`, `docs/sbom.cyclonedx.json` |
| **SOC Dashboard** | 13 dedicated views, deep-link hash routing, command palette (`/` or `Ctrl+K`), responsive drawer navigation, explicit `LIVE` vs `[FIXTURE]` separation | [apps/dashboard/](apps/dashboard/README.md), [DESIGN.md](DESIGN.md) |

Detection quality figures (precision and recall of `1.00`) are measured **on synthetic labelled fixtures only**. They are not a statement about real-world detection performance.

---

## SOC Dashboard Views & Theme

The dashboard at `http://127.0.0.1:3000` implements 13 dedicated views:
- **Overview** (`#/overview`) — KPI summary, `[FIXTURE]` vs `LIVE` mode banner, scope & safety status, and MITRE ATT&CK tactic distribution.
- **Assets** (`#/assets`) — Monitored lab endpoints, OS, IP/CIDR scope, and containment state.
- **Alerts** (`#/alerts`) — Severity-filtered alert queue with rule linkage and triage details.
- **Cases** (`#/cases`) — 12 sanitised incident investigation reports with timeline and evidence links.
- **Detections** (`#/detections`) — 50 Sigma rules, SPL/KQL translations, and 100-fixture precision/recall results.
- **Identity** (`#/identity`) — Active Directory and Entra ID audit findings (`security/identity/ad_entra_auditor.py`).
- **Cloud** (`#/cloud`) — AWS and Azure security posture drift findings (`security/cloud/drift_detector.py`).
- **Network** (`#/network`) — Zeek and Suricata east-west correlation (`security/network/zeek_suricata_correlator.py`).
- **Evidence** (`#/evidence`) — SHA-256 forensic artefact manifests and append-only custody log (`forensics/manifest.py`).
- **Playbooks** (`#/playbooks`) — 10 allowlisted SOAR playbooks with dual-control approval and rollback.
- **Compliance** (`#/compliance`) — Control mappings across ISO 27001, NIST, NCSC CAF, and Cyber Essentials.
- **Integrations** (`#/integrations`) — Contract v1 adapters (`wazuh`, `shielddesk`, `cloudsentinel`, `identitysentinel`, `sentinel-iot`).
- **Settings** (`#/settings`) — Lab scope manifest, emergency-stop state, role switcher, and accessibility preferences.

Visual design uses the **Carbon Black / Graphite / Warm Ivory / Signal Orange** palette (`#090A0B` background, `#141618` surface, `#202326` secondary surface, `#34383D` borders, `#F2F0E9` primary text at `17.38:1` WCAG AAA contrast, `#9CA3AF` secondary text at `7.80:1`, `#FF6B35` Signal Orange primary actions at `6.99:1`, and `#52E5B5` Digital Mint healthy status at `12.49:1`).

### Screenshots

**Overview (`#/overview`)** — Portfolio readiness, `[FIXTURE + LIVE PROBE LABELLED]` mode indicator, and scope/safety controls:

![CyberRange Enterprise SOC Dashboard — Overview](docs/screenshots/dashboard-overview.jpg)

**SIEM Alert Triage Queue (`#/alerts`)** — Correlated alerts with source provenance links, severity badges, and rule inspection:

![CyberRange Enterprise SOC Dashboard — Alerts](docs/screenshots/dashboard-alerts.jpg)

**Investigation Cases (`#/cases`)** — 12 sanitised incident investigation reports with ATT&CK technique tags and SHA-256 evidence manifests:

![CyberRange Enterprise SOC Dashboard — Cases](docs/screenshots/dashboard-cases.jpg)

---

## Repository Structure

| Directory | Purpose |
|---|---|
| `apps/api/` | FastAPI REST API v1 service, SQLAlchemy 2.0 models (19 tables), Alembic migrations, OIDC/RBAC, scope & SSRF guards, connectors, response executor |
| `apps/dashboard/` | Node.js SOC Command Center (`server.mjs`), typed TypeScript API client (`src/lib/api-client.ts`), and accessible shell view model (`src/components/DashboardShell.ts`) |
| `automation/` | Python catalogue generators, local lab seeder, CycloneDX SBOM & backup verifier (`automation/python/`), PowerShell read-only audit (`automation/powershell/`), and 10 SOAR playbooks (`automation/soar/`) |
| `compliance/` | Control-to-evidence manifests for ISO 27001, NIST, NCSC CAF, and Cyber Essentials |
| `detections/` | 50 Sigma rules (`sigma/`), 100 labelled test fixtures (`fixtures_catalogue_100.json`), Splunk SPL (`splunk/`), Microsoft Sentinel KQL (`kql/`), and YARA (`yara/`) |
| `docs/` | Release status, deployment guide, requirements traceability matrix, ATT&CK coverage, ISO 27001 gap assessment, architecture diagrams, SBOM, and ADRs (`docs/adr/`) |
| `forensics/` | SHA-256 evidence manifest and chain-of-custody verification (`manifest.py`) |
| `infrastructure/` | Reference lab manifests for Terraform (`aws/`, `azure/`), Ansible, Active Directory, and segmented lab networking |
| `integrations/` | Versioned JSON integration contracts (`cloudsentinel`, `identitysentinel`, `sentinel-iot`, `shielddesk`) |
| `investigations/` | 12 sanitised case reports (`CASE-2026-0001`..`0012`) and 5 threat hunting reports (`HUNT-2026-01`..`05`) |
| `security/` | Domain collectors and auditors for SIEM, EDR, Identity, Cloud, Network, and Threat Intelligence |
| `simulations/` | Benign simulation runner (`benign_runner.py`) gated by scope manifest and approval |
| `tests/` | Unit, integration (Alembic migrations), security (threat-model invariants), and end-to-end SOC workflow tests |

---

## Requirements

- **Python** 3.12 or later
- **Node.js** 22 or later
- **Docker Engine** with Compose v2 (optional; required only for the container stack)

## Quick Start (No Docker)

```powershell
# 1. Seed the local SQLite database (cyberrange_local.db) with the fixture portfolio dataset
python automation/python/seed_local_lab.py

# 2. Terminal 1 — Start the FastAPI REST API on http://127.0.0.1:8000/api/v1
python automation/python/run_local_api_server.py

# 3. Terminal 2 — Start the SOC Dashboard on http://127.0.0.1:3000
node apps/dashboard/server.mjs
```

## Verification

```powershell
# Run all unit, integration, security, and end-to-end Python tests (37 tests)
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/unit tests/integration tests/security tests/e2e -v

# Verify frontend TypeScript API client, DESIGN.md tokens, and all 13 SOC views
node tests/unit/verify_frontend_contracts.mjs

# Verify WCAG colour contrast ratios for the active theme
python automation/python/release_polish.py
```

## Container Stack

```powershell
Copy-Item .env.example .env      # Set POSTGRES_PASSWORD and OIDC configuration values
docker compose up --build -d
docker compose down --volumes --remove-orphans   # Teardown and rollback
```

See [Deployment Guide](docs/DEPLOYMENT.md) for configuration, teardown, and rollback details.

---

## Documentation Index

| Document | Purpose |
|---|---|
| [Release Status & Known Limitations](docs/RELEASE_STATUS.md) | What is verified, what is not, and open release gates |
| [Deployment Guide](docs/DEPLOYMENT.md) | Configuration, startup, teardown, and rollback |
| [Requirements Traceability Matrix](docs/REQUIREMENTS_TRACEABILITY_MATRIX.md) | Requirement-to-test mapping and phased development plan |
| [ATT&CK Coverage Matrix](docs/ATTACK_COVERAGE.md) | MITRE ATT&CK technique tags per rule (fixture-tested only) |
| [ISO 27001 Sample Gap Assessment](docs/ISO27001_GAP_ASSESSMENT.md) | Sample engineering self-assessment (not an external audit) |
| [Architecture Diagrams](docs/ARCHITECTURE_DIAGRAMS.md) | Context, sequence, data model, and detection pipeline |
| [Demo Walkthrough](docs/DEMO_WALKTHROUGH.md) | Scripted walkthrough of the local lab |
| [Architecture Decision Records](docs/adr/README.md) | Design decisions and specification reconciliations |
| [Contributing](CONTRIBUTING.md) | Engineering rules, change process, and vulnerability reporting |
| [Changelog](CHANGELOG.md) | Release history |
| Root specifications | [PRD.md](PRD.md), [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), [API_CONTRACTS.md](API_CONTRACTS.md), [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md), [DESIGN.md](DESIGN.md), [TESTING.md](TESTING.md), [DETECTION_ENGINEERING.md](DETECTION_ENGINEERING.md), [LAB_SETUP.md](LAB_SETUP.md) |

## Safety Model

- **Default-deny scope manifest**: Private RFC 1918 lab CIDRs (`10.77.10.0/24..30.0/24`), explicit asset allow-list, and fixed connector origins.
- **No arbitrary command or URL execution**: Response actions use a typed, allowlisted catalogue.
- **Separation of duties**: The requester can never approve their own response action; approvals bind to a canonical SHA-256 `parameter_hash`.
- **Visible fixture labelling**: Fixtures are explicitly labelled `[FIXTURE]`; live and fixture data are never mixed silently.
- **Human-in-the-loop**: Cloud provisioning, active simulations, and destructive actions require explicit human approval.

## Author & Maintainer

- **Anand Binu Arjun** — [abarjun.online](https://abarjun.online)

## Licence

Copyright 2026 Anand Binu Arjun. Licensed under the Apache License 2.0. See [LICENSE](LICENSE).
