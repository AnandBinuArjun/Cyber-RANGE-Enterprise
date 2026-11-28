# Release Status and Known Limitations

Status date: 2026-11-28. This document states only what has been executed and observed. Anything not listed as verified should be treated as unverified.

## Verified (executed in this repository)

| Item | Command | Result |
|---|---|---|
| Unit, integration, security and e2e suites | `python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/unit tests/integration tests/security tests/e2e` | 37 passed |
| Alembic upgrade, downgrade, upgrade (SQLite) | `tests/integration/test_migrations_and_schema.py` | Passed |
| Frontend contract and layout assertions | `node tests/unit/verify_frontend_contracts.mjs` | Passed (static source checks) |
| Colour contrast (computed) | `automation/python/release_polish.py` | Warm Ivory `#F2F0E9` on Carbon Black `#090A0B` 17.38:1, Titanium `#9CA3AF` 7.80:1, Signal Orange `#FF6B35` 6.99:1, Digital Mint `#52E5B5` 12.49:1 |
| SBOM generation | CycloneDX 1.5, 44 components | `docs/sbom.cyclonedx.json` |

## Not verified or not available

1. **No real SIEM validation.** No Wazuh manager was available. The adapter is tested against a mock HTTP transport only. The "live" event in tests is a read of the local Windows host (event log, or an OS probe when the event log is access-denied). It is not a Wazuh-forwarded endpoint event, so the Phase 1 acceptance criterion (a real benign event from endpoint through SIEM to case) is **not demonstrated**.
2. **No PostgreSQL run.** Tests execute on SQLite. The PostgreSQL path (`asyncpg`) and the Compose stack have not been started because Docker is not installed on the build host.
3. **No hypervisor lab.** Host resources (about 7.8 GB RAM, about 16.7 GB free disk) are below the `LAB_SETUP.md` recommendation, so AD, Windows and Linux endpoints, Zeek and Suricata were not deployed. Identity, network and cloud results come from fixtures.
4. **Detection metrics are fixture-based.** Precision and recall of 1.00 reflect synthetic, self-authored positive and negative fixtures and say nothing about real telemetry. Rule logic is a simplified selector evaluator, not a full Sigma engine. SPL and KQL translations are not executed against Splunk or Sentinel.
5. **No browser testing.** The dashboard has not been exercised with Playwright or any browser automation. Responsive behaviour and accessibility are implemented to the specification but not machine-verified end to end.
6. **CI not run.** `.github/workflows/ci.yml` has never executed on GitHub. Actions are referenced by version tag because commit SHAs could not be verified offline; pin each to a reviewed SHA before relying on it. Dependabot is configured to keep them current.
7. **Authentication.** Tests use a labelled HS256 fixture key. A real OIDC provider with JWKS and RS256 is not wired. The dashboard embeds fixture role tokens for demonstration; this must not be exposed beyond localhost.
8. **Response actions** change fixture asset state only. No real endpoint, directory or firewall is modified.
9. **Compliance mappings** are engineering evidence mappings. They are not certification, and no external assessment was performed.
10. **Dependency and image scanning** (Trivy, Semgrep, Gitleaks) have not been run locally.

## Release gates still open

- Run CI on a clean GitHub runner and fix failures.
- Validate one real benign event from an enrolled endpoint through Wazuh to a case.
- Start the Compose stack and run the suite against PostgreSQL.
- Replace fixture OIDC with a real provider and remove embedded tokens from the dashboard.
- Run browser-based accessibility and responsive tests.
- Obtain reviewer approval for any privileged operation.

## Rollback

Database: `alembic -c apps/api/alembic.ini downgrade base`. Containers: `docker compose down --volumes --remove-orphans`. Local data: delete `cyberrange_local.db` and re-run the seeder.
