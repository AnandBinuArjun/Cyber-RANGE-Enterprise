# Contributing

Read `AGENTS.md` and the root specifications before changing code.

## Rules

- Never fabricate telemetry, metrics, integration status, screenshots or test results. Label fixtures `[FIXTURE]`.
- Default to offline, read-only, deny-by-default behaviour. No production targets, public scanning or real credentials.
- Do not run destructive commands, cloud provisioning or active simulations without explicit human approval and a verified scope.
- Use typed models, migrations, UTC timestamps, redacted structured logs, parameterised SQL and bounded pagination.
- Keep secrets out of Git. Pin dependencies and check licences.

## Change process

1. Record non-obvious decisions as an ADR in `docs/adr/`.
2. Make small vertical changes with tests and documentation.
3. Run the full verification commands in the README and report actual results.
4. Update `docs/REQUIREMENTS_TRACEABILITY_MATRIX.md` and `docs/RELEASE_STATUS.md` when scope or evidence changes.

## Maintainer

- **Anand Binu Arjun** — [abarjun.online](https://abarjun.online)

## Reporting vulnerabilities

Use private repository security advisories where enabled. Do not open public issues for vulnerabilities.
