# Changelog

All notable changes are recorded here. Dates are UTC.

## [0.1.0] - 2026-11-27

### Added
- Monorepo foundation: `.gitignore`, `.env.example`, Docker Compose, pinned requirements, CI workflow (not yet executed upstream).
- FastAPI REST API v1 with OIDC validation, six-role RBAC, scope manifest and SSRF egress guard.
- 19-table schema with composite lab foreign keys and an Alembic migration.
- Read-only Wazuh adapter (mock-transport tested), forensic manifests, detection runner.
- 50 Sigma rules with SPL and KQL translations and 100 labelled fixtures; 12 case reports; 5 hunts; 10 playbooks.
- Allow-listed response executor with independent approval and rollback (fixture state only).
- SOC dashboard with 13 views, command palette, responsive layout and brand logo.
- CycloneDX 1.5 SBOM, Apache-2.0 licence, release status documentation.

### Changed
- Adopted the Carbon Black (`#090A0B`), Graphite (`#141618`), Gunmetal (`#202326`), Structural Grey (`#34383D`), Warm Ivory (`#F2F0E9`), Titanium (`#9CA3AF`), Signal Orange (`#FF6B35`), and Digital Mint (`#52E5B5`) theme across the dashboard, design specification, typed client, and docs.
- Removed an unmeasured time-series chart and latency caption from the dashboard Overview.
- Corrected quoted contrast ratios to computed values (`17.38:1` primary text on background, `7.80:1` secondary text, `6.99:1` Signal Orange, `12.49:1` Digital Mint).

### Known limitations
See [docs/RELEASE_STATUS.md](docs/RELEASE_STATUS.md).
