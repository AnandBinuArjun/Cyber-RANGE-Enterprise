# tests/integration — Integration & Migration Tests

Contains database schema and migration verification tests:
- `test_migrations_and_schema.py`: Verifies all 19 relational tables, composite `lab_id` foreign keys, and Alembic `upgrade head` -> `downgrade base` -> `upgrade head` round-trips.

Run with:
```powershell
python -m pytest -c apps/api/pyproject.toml -p no:asyncio -p no:anyio tests/integration -v
```
