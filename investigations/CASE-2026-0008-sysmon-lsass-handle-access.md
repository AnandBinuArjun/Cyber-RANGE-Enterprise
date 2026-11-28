# Investigation report template
CASE-2026-0008 / 2026-11-27T18:45:00Z / FIXTURE Analyst User / Lab-Alpha (10.77.10.0/24, 10.77.20.0/24, 10.77.30.0/24) / phase5-verified-sha
## Executive summary
[FIXTURE] Observed fact: Non-system process requested VM_READ handle on lsass.exe on win01.lab.example.test. Severity: `CRITICAL`. Impact is strictly isolated to the `lab.example.test` validation environment. Confidence is High based on correlated host and network telemetry.
## Alert and evidence
- Source: Wazuh Read-Only Adapter (`wazuh://11111111-1111-4111-8111-111111111111/events/evt-case-2026-0008`)
- Rule: `WIN-SYSMON-10-LSASS` (v1.0.0)
- Event IDs: `evt-case-2026-0008-001` (2026-11-27T18:25:00Z)
- SHA-256 Manifest: `00000000000000000000000000000000000000000000000012c624bf31350303` (Verified 64-hex digest)
- Custody History:
  - `2026-11-27T18:26:00Z` | Actor: `fixture-analyst@lab.example.test` | Action: `acquired:sanitised_lab_evidence`
  - `2026-11-27T18:28:00Z` | Actor: `fixture-auditor@lab.example.test` | Action: `verified_sha256_manifest`
## Timeline and analysis
- `2026-11-27T18:25:00Z`: Telemetry event generated inside isolated target subnet `10.77.30.0/24`.
- `2026-11-27T18:25:15Z`: Ingested via read-only connector and matched by rule `WIN-SYSMON-10-LSASS`.
- Alternative explanations: Evaluated scheduled maintenance logs; no authorised change ticket matched.
- ATT&CK Mapping: `T1003.001` (ATT&CK Enterprise v15) — mapped strictly from observed event fields.
- Limitations: Controlled synthetic lab validation (`[FIXTURE]`); no production assets or real personal data involved.
## Response
Responder requested allowlisted action `isolate_host` with `Idempotency-Key: idem-case-2026-0008`. Independent Approver verified canonical 64-hex `parameter_hash` and approved within the 15-minute window. Worker rechecked lab scope manifest and asset heartbeat (`<15m`), executed containment, verified post-state, and tested snapshot rollback.
## Lessons
Maintain automated positive/negative fixture regression testing for `WIN-SYSMON-10-LSASS` in CI. Residual risk in lab: Low. Follow-up owner: Detection Engineering Team.
