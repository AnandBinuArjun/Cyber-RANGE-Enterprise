# Security and threat model
## Scope
Only owned, explicitly authorised lab assets. Maintain allowlist of asset IDs, CIDRs and cloud account IDs; default deny. No real malware, credential theft, external targets or production data. Use benign test artefacts and isolated snapshots.
## Threats and controls
| Threat | Control |
|---|---|
| Cross-lab access | Server-side lab membership, composite foreign keys, scoped queries and isolation tests |
| Token theft | OIDC, short-lived sessions, secure HttpOnly cookies, CSRF protection |
| SSRF | Fixed connector destinations, egress allowlist, reject arbitrary URLs and redirects |
| Command injection | Typed action catalogue, no arbitrary shell, least-privilege executor |
| Evidence tampering | SHA-256 manifests, append-only custody log, restricted storage |
| Replay | Idempotency keys, expiring approvals, nonce and action parameter binding |
| Supply chain | Lockfiles, SBOM, dependency and image scanning |
| Secret exposure | Secret manager/env injection, redaction, secret scanning |
## Roles
Viewer reads; analyst triages and creates cases; responder requests actions; approver independently authorises; administrator manages lab and connectors; auditor reads audit evidence. No self-approval. Service identities scoped separately.
## Response safety
Preview -> request -> independent approval -> scope recheck -> execution -> verification -> rollback if required. Fail closed on expired approval, missing heartbeat or scope mismatch. Emergency stop disables executor. Audit every transition.
## Data
Synthetic identities only; configurable retention (default 30 days raw lab telemetry, 90 days metadata), evidence retention by case policy. Encrypt in transit and at rest; document deletion and backups. No compliance certification claim. Report vulnerabilities privately via repository security advisories when enabled.
