# ADR 0002: Phases 1–5 Complete Architecture — Telemetry, Detections, Identity/Cloud/Network, Response Safety, and Governance

- **Status**: Accepted
- **Date**: 2026-11-27
- **Deciders**: Principal Cybersecurity Engineer / Platform Architect / Detection Engineer / QA Lead
- **Phases Covered**: Phase 1, Phase 2, Phase 3, Phase 4, Phase 5

## Context

The user requested completion of all remaining phases (Phases 1 through 5) while adhering strictly to `AGENTS.md` and `ANTIGRAVITY_PROMPT.md`:
- Never fabricate telemetry, integration status, screenshots, or passing tests.
- Fixtures must be visibly labelled (`[FIXTURE]`).
- Default to offline/local, read-only connectors and deny-by-default permissions.
- No production targets, public scanning, cloud provisioning, or active destructive simulations without explicit human approval.

## Architectural Decisions by Phase

### Phase 1 — Real Telemetry & Wazuh Read-Only Adapter
1. **Wazuh Read-Only Adapter (`apps/api/cyberrange_api/connectors/wazuh.py`)**:
   - Enforces TLS verification (`verify_tls=True` with custom CA bundle path support) and SSRF egress validation via `ScopeManifest.verify_egress_url()` before any network socket is opened.
   - Implements bounded pagination (`limit` max 200, `offset` cursor), durable checkpoint progression (`connectors.checkpoint`), bounded exponential backoff retries (max 3 attempts), dead-letter tracking, and `(connector_id, source_event_id)` idempotent deduplication.
2. **Real Windows Event Live Capture vs. Fixture Separation (`security/siem/windows_event_collector.py`)**:
   - Because Wazuh OVA / multi-VM deployment is blocked by host RAM (7.78 GB) and disk (16.67 GB free), we provide a read-only local Windows Event Log reader using standard Windows `wevtutil qe Security /c:1 /rd:true /f:xml` (or `System` log if `Security` requires elevation) to ingest one real benign local Windows event end-to-end when run on a Windows host, while keeping synthetic test fixtures explicitly labelled `data_mode="fixture"`.

### Phase 2 — Detection Engineering & Forensics
1. **Multi-Backend Versioned Rule Catalogue (`detections/{sigma,splunk,kql,yara}`)**:
   - Implements all 6 initial backlog detections from `DETECTION_ENGINEERING.md` (`WIN-AUTH-4625` Repeated failed logons, `WIN-IAM-4728` New privileged group member, `WIN-EXEC-4104` Suspicious script execution, `WIN-AUDIT-4719` Audit policy change, `CLOUD-IAM-DRIFT` Cloud IAM policy drift, `NET-ZEEK-DNS` Unusual DNS volume) across Sigma YAML, Splunk SPL, Microsoft Sentinel KQL, and YARA rules.
2. **Deterministic Fixture Runner & Metrics (`apps/api/cyberrange_api/detections/runner.py`)**:
   - Evaluates rule definitions against labelled positive and negative fixture datasets, computing true positives, false positives, true negatives, false negatives, precision, recall, and detection latency, and persists each run with the git commit SHA into `detection_tests`.
3. **Forensic Manifests, Custody & Investigation Reports (`forensics/manifest.py`, `investigations/`)**:
   - Enforces 64-character lowercase hex SHA-256 verification on all evidence artefacts, append-only `custody` log transitions, and Markdown export strictly conforming to `INVESTIGATION_TEMPLATE.md`.

### Phase 3 — Identity, Network & Cloud Security
1. **Active Directory & Optional Entra ID Read-Only Audit (`security/identity/ad_entra_auditor.py`, `infrastructure/active-directory/`)**:
   - Audits synthetic AD users/groups (`lab.example.test`) for privileged group changes (`Domain Admins`, `Enterprise Admins`), stale accounts, and password-never-expires flags, plus an optional read-only Microsoft Graph adapter.
   - Explicitly records Microsoft Entra ID P2 license boundaries for PIM and Conditional Access per `ANTIGRAVITY_PROMPT.md`.
2. **Network Telemetry Correlator (`security/network/zeek_suricata_correlator.py`)**:
   - Parses Zeek DNS/conn logs and Suricata EVE JSON alerts and correlates them by private lab IP (`10.77.30.0/24`) and UTC timestamp window with endpoint assets and alerts.
3. **Cloud Read-Only Inventory, Drift Engine & Terraform Plans (`security/cloud/drift_detector.py`, `infrastructure/terraform/{aws,azure}`)**:
   - Evaluates synthetic/read-only AWS IAM and Azure RBAC policy snapshots against approved baselines with account provenance (`aws:<12-digit>`, `azure:<uuid>`).
   - Provides offline-validatable Terraform configuration files (`main.tf`, `variables.tf`, `outputs.tf`) gated strictly on human approval (`terraform plan` only; zero cloud provisioning executed).

### Phase 4 — Response Safety, Rollback & External Adapters
1. **Allowlisted Lab Action Executor & Rollback Engine (`apps/api/cyberrange_api/response/executor.py`, `simulations/benign_runner.py`)**:
   - Processes transactional `outbox` jobs only after independent worker re-verification of: (a) global & lab `emergency_stop == False`, (b) `ActionState.APPROVED`, (c) `expires_at > utc_now()`, (d) `approver_id != requested_by`, (e) `parameter_hash` integrity, (f) target asset allowlisted in `ScopeManifest`, and (g) asset heartbeat `< 15 minutes`.
   - Supports deterministic verification and automatic or manual rollback (`ActionState.ROLLED_BACK`) with full audit trail.
2. **Contract-Tested External Adapters (`integrations/`, `apps/api/cyberrange_api/connectors/external_adapters.py`)**:
   - Read-only / scoped contract-tested adapters for Splunk, Microsoft Sentinel, TheHive, Shuffle SOAR, MISP, plus portfolio contracts for ShieldDesk, CloudSentinel, IdentitySentinel, and Sentinel-IoT.

### Phase 5 — Accessible Dark Dashboard, Compliance Mapping, SBOM & Recovery
1. **WCAG AA Dark Enterprise UI (`apps/dashboard/`)**:
   - Implements the complete 13-section navigation, live vs. fixture badge (`LIVE` / `FIXTURE`), last successful sync indicator, loading/empty/stale/error/permission-denied states, keyboard navigation (`tabIndex`, visible `:focus-visible` outline), `prefers-reduced-motion` support, and disabled-by-default destructive controls.
2. **Compliance Evidence Mappings (`compliance/{iso27001,nist,ncsc-caf,cyber-essentials}`)**:
   - Maps technical controls and test evidence across ISO/IEC 27001:2022, NIST CSF 2.0 / 800-53r5, NCSC CAF v3.2, and Cyber Essentials with explicit `assessment_status` and non-certification disclaimers.
3. **CycloneDX SBOM & Backup/Restore Verification (`automation/python/sbom_and_backup.py`)**:
   - Generates a deterministic CycloneDX 1.5 JSON SBOM from `apps/api/requirements.lock.txt` and `apps/dashboard/package.json`, and executes an automated database + evidence manifest backup and cryptographic SHA-256 restoration test.
