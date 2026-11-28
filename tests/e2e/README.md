# tests/e2e — End-to-End SOC Workflow Tests

Exercises the complete local SOC workflow:
- `test_e2e_soc_workflow.py`: Verifies telemetry ingestion, detection evaluation, case creation, forensic evidence manifest generation, approval-gated response execution, and rollback across the FastAPI service.

Run with:
```powershell
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/e2e -v
```
