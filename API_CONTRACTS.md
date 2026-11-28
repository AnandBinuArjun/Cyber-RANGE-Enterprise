# REST API v1
Base /api/v1/labs/{lab_id}. OIDC authenticated; membership checked on every request. JSON, UTC ISO 8601, UUIDs. Cursor pagination default 50 max 200; bounded date filters. Errors use application/problem+json with correlation ID. 401 unauthenticated, 403 forbidden, 404 inaccessible resource, 409 state conflict, 422 validation, 429 throttled, 503 unavailable.
| Method/path | Request | Response | Role |
|---|---|---|---|
| GET /assets | cursor,status | paginated assets | viewer |
| GET /alerts | severity,status,from,to | paginated alerts | viewer |
| GET /alerts/{id} | none | alert + provenance | viewer |
| POST /cases | title,severity,alert_ids | 201 case | analyst |
| PATCH /cases/{id} | status,owner_id,version | updated case | analyst |
| POST /cases/{id}/timeline | note | 201 entry | analyst |
| POST /cases/{id}/evidence | multipart file,metadata | 201 hash manifest | analyst |
| GET /evidence/{id} | none | authorised metadata/download | analyst/auditor |
| GET /rules | backend,status | paginated rules | viewer |
| POST /rules/{id}/tests | fixture_id | 202 job | analyst |
| GET /connectors | none | redacted health | viewer |
| POST /connectors/{id}/sync | none | 202 job | admin |
| POST /actions | case_id,asset_id,type,parameters | 201 pending action | responder |
| POST /actions/{id}/approve | decision,parameter_hash | approved/rejected | approver |
| POST /actions/{id}/execute | none | 202 job | responder |
| GET /jobs/{id} | none | state,result summary | authorised member |
| GET /audit | cursor,from,to | audit records | auditor |
| GET /controls | framework | assessment records | viewer |
## Example
```json
{"title":"Synthetic privileged group change","severity":"high","alert_ids":["00000000-0000-4000-8000-000000000001"]}
```
Mutating action endpoints require Idempotency-Key; approvals bind exact parameter hash and expiry. Execution worker independently checks scope and approval. No generic command or arbitrary URL endpoints. Generate OpenAPI from FastAPI models and contract-test against frontend types. Health endpoints expose no secrets.
