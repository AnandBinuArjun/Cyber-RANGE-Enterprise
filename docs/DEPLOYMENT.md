# Deployment Guide

## Prerequisites

Python 3.12+, Node.js 22+, and (for containers) Docker Engine with Compose v2. Review [Release Status](RELEASE_STATUS.md) first; the container path has not yet been run.

## Configuration

Copy `.env.example` to `.env` and set values outside version control.

| Variable | Purpose | Note |
|---|---|---|
| `POSTGRES_PASSWORD` | Database password | Required; compose refuses to start without it |
| `DATABASE_URL` | SQLAlchemy URL | `postgresql+asyncpg://...` for containers |
| `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_VERIFY_KEY` | Token validation | Use a real provider; never commit keys |
| `CYBERRANGE_DATA_MODE` | `fixture` or `live` | Defaults to `fixture` |
| `EMERGENCY_STOP_GLOBAL` | Fail-closed switch for actions | `true` disables request, approval and execution |

Secrets must be injected via environment or a secret manager. Do not commit `.env`.

## Local startup (SQLite)

```powershell
python automation/python/seed_local_lab.py
python automation/python/run_local_api_server.py
node apps/dashboard/server.mjs
```

The servers bind to `127.0.0.1` only. Do not publish them to a network without real authentication in front.

## Container startup

```powershell
docker compose up --build -d
docker compose ps
```

## Database migrations

```powershell
$env:PYTHONPATH = "apps/api"
$env:DATABASE_URL = "sqlite:///./cyberrange_local.db"
python -m alembic -c apps/api/alembic.ini upgrade head
```

## Teardown and rollback

```powershell
docker compose down --volumes --remove-orphans
python -m alembic -c apps/api/alembic.ini downgrade base
```

Cloud resources are out of scope until explicitly approved. Terraform under `infrastructure/terraform/` is for `terraform plan` review only.
