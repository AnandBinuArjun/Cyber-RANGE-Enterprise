# automation/python — Catalogue Generators, SBOM, Backup Verification & Local Servers

## Scripts
- [generate_full_catalogue.py](generate_full_catalogue.py): Generates the 50 Sigma rules, 100 labelled positive/negative fixtures, 12 investigation reports, 10 SOAR playbooks, and 5 threat hunts.
- [seed_local_lab.py](seed_local_lab.py): Seeds `cyberrange_local.db` with all 50 rules, 100 fixture runs, 12 cases, 10 playbooks, 8 compliance mappings, and 1 live local Windows host event.
- [sbom_and_backup.py](sbom_and_backup.py): Generates the CycloneDX 1.5 JSON SBOM from pinned lockfiles and executes cryptographic SHA-256 SQLite/PostgreSQL backup and restoration verification.
- [run_local_api_server.py](run_local_api_server.py): Launches the local FastAPI REST API v1 server on `http://127.0.0.1:8000/api/v1`.
- [finalize_repository.py](finalize_repository.py): Generates the 50-rule SPL/KQL translations, infrastructure manifests, and directory documentation.
