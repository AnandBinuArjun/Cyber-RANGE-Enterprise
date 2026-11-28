# tests/unit — Unit & Contract Tests

Contains fast, isolated unit tests and frontend contract checks:
- `test_health_and_config.py`: Configuration defaults, OIDC settings, and `/api/v1/health` / `/api/v1/ready` contracts.
- `test_rbac_and_oidc.py`: JWT verification (`iss`, `aud`, `exp`, `sub`) and 6-role lab-scoped RBAC enforcement.
- `test_scope_manifest.py`: Private RFC 1918 CIDR checks, asset allowlists, cloud sandbox validation, and SSRF egress blocking.
- `test_phases_1_to_5.py`: Detection runner precision/recall on 100 fixtures, Wazuh mock adapter, forensic SHA-256 manifests, compliance mappings, and response executor approval/rollback invariants.
- `verify_frontend_contracts.mjs`: Verifies `DESIGN.md` color tokens, all 13 navigation views, and accessibility contracts in `apps/dashboard/`.

Run with:
```powershell
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/unit -v
node tests/unit/verify_frontend_contracts.mjs
```
