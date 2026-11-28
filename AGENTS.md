# Engineering agent instructions
Read all root specifications before editing. Inspect existing code and record assumptions in docs/adr/. Implement small vertical slices; update tests and docs with each change. Prefer upstream tools over reimplementing security engines.
## Rules
- Never fabricate telemetry, integration status, screenshots or passing tests. Fixtures must be visibly labelled.
- Default to offline/local, read-only connectors and deny-by-default permissions. No production targets, public scanning or real credentials.
- Never execute destructive commands, cloud provisioning or active simulations without explicit human approval and a verified scope.
- Use typed API models, migrations, UTC timestamps, structured redacted logs, parameterised SQL and bounded pagination.
- Keep secrets outside Git; pin dependencies and verify upstream licenses. Do not commit proprietary installers or evidence containing personal data.
- Run unit, integration and security tests; report actual commands, results and blockers. Do not claim tests ran when unavailable.
## Definition of done
Acceptance criterion demonstrated, tests passing, threat model updated, docs reproducible, rollback documented, no secrets, reviewer approval for privileged operations.
