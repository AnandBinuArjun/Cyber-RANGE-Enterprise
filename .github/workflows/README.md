# .github/workflows — DevSecOps CI Pipeline

Contains [ci.yml](ci.yml), which executes on every push and pull request to `main` using commit-pinned GitHub Actions:
1. **API Unit, Integration, Migration & Security Suite**: Runs `alembic upgrade head` -> `downgrade base` -> `upgrade head` and `pytest tests/unit tests/integration tests/security tests/e2e`.
2. **Dashboard TypeScript & Accessibility Contract Check**: Runs `node tests/unit/verify_frontend_contracts.mjs`.
3. **Security Gates**: Runs Gitleaks secret scanning and Trivy filesystem & IaC vulnerability scanning.
