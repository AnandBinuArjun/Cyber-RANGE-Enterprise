# tests/security — Threat Model & Security Invariant Tests

Verifies security boundaries defined in [SECURITY.md](../../SECURITY.md):
- Cross-lab IDOR denial
- SSRF destination blocking (loopback, link-local metadata, non-allowlisted origins)
- Separation of duties (self-approval rejection)
- Expired approval and replay protection
- Parameter-hash tamper detection
- Lab scope violation rejection and secret redaction in logs

Run with:
```powershell
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/security -v
```
