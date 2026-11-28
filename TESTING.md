# Testing strategy
| Layer | Tests | Gate |
|---|---|---|
| Unit | Parsers, RBAC, scope validation, hashes, state transitions | All pass |
| Integration | PostgreSQL migrations, queue retries, connector contract fixtures | All pass |
| Live lab | Real endpoint event to SIEM to case | Evidence captured |
| Security | Cross-lab IDOR, SSRF, CSRF, injection, expired approvals, replay | No unresolved critical/high findings without documented release block |
| Detection | Positive and negative fixtures, live benign validation | Per-rule results recorded |
| Recovery | Backup restore, duplicate delivery, connector outage, rollback | Verified |
| UI | Keyboard, contrast, empty/error/stale states, Playwright workflows | Pass |
## CI
Run lint, type checks, pytest, frontend tests, migration checks, secret scanning, Semgrep, Trivy and SBOM generation. Use ephemeral services and synthetic fixtures. No cloud credentials on untrusted PRs. Pin actions to reviewed commits. Live lab tests manually gated.
## Evidence template
Test ID, commit SHA, environment, prerequisites, expected/actual outcome, timestamps, sanitised artefacts, reviewer, limitations. Mark skipped tests and reasons. Never claim a test passed without execution.
