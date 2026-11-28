# PostgreSQL logical schema
Use UUID primary keys, timestamptz UTC, explicit migrations and foreign keys. All lab-scoped tables include lab_id; use composite foreign keys to prevent cross-lab references. Enforce membership in API and database policies where practical.
| Table | Fields (in addition to id) |
|---|---|
| labs | name, scope_json, status, created_at |
| users | oidc_subject unique, display_name |
| memberships | lab_id, user_id, role; unique lab/user |
| assets | lab_id, external_id, hostname, platform, last_seen, status |
| connectors | lab_id, type, config_redacted, secret_ref, checkpoint, last_success |
| events | lab_id, connector_id, source_event_id, asset_id nullable, occurred_at, ingested_at, summary, raw_ref |
| rules | lab_id, rule_key, version, backend, definition, status |
| alerts | lab_id, event_id, rule_id nullable, severity, status, dedup_key |
| cases | lab_id, title, severity, status, owner_id, opened_at, closed_at |
| case_alerts | lab_id, case_id, alert_id |
| timeline | lab_id, case_id, actor_id, occurred_at, note |
| evidence | lab_id, case_id, storage_key, sha256, size_bytes, acquired_at, collector_id |
| custody | lab_id, evidence_id, actor_id, action, occurred_at |
| actions | lab_id, case_id, asset_id, action_type, parameters, state, requested_by, expires_at, idempotency_key |
| approvals | lab_id, action_id, approver_id, decision, parameter_hash, decided_at |
| audit | lab_id, actor_id, operation, resource_id, occurred_at, outcome, correlation_id |
| outbox | lab_id, action_id, payload, state, attempts |
| controls | lab_id, framework, control_key, assessment_status, evidence_id nullable |
| detection_tests | lab_id, rule_id, fixture_ref, expected, actual, tested_at, commit_sha |
## Constraints
Unique connector/source_event_id, lab/dedup_key, lab/idempotency_key, lab/rule_key/version. Severity and state enums; evidence hash exactly 64 hex characters. Index lab/time, lab/status, case timeline and asset heartbeat. Append-only audit/custody permissions. Never store plaintext connector secrets or full raw logs. Use Alembic migrations with upgrade/downgrade tests; retention jobs preserve case evidence according to policy.
