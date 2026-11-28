# Architecture
```mermaid
flowchart LR
  E[Windows Linux AD] --> W[Wazuh]
  N[Zeek Suricata] --> W
  C[AWS Azure] --> A[Read-only adapters]
  W --> A
  S[Splunk Sentinel optional] --> A
  A --> Q[Redis worker queue]
  Q --> P[FastAPI service]
  P --> D[(PostgreSQL metadata)]
  P --> O[Encrypted evidence storage]
  U[Next.js UI] --> P
  P --> G[Approval gate]
  G --> X[Lab action executor]
```
## Boundaries
Management network hosts API/UI; monitoring network hosts SIEM; isolated target network hosts test endpoints. Default deny inter-zone traffic; allow only documented telemetry and management flows. No inbound internet exposure. Separate cloud sandbox accounts/subscriptions.
## Components
Next.js TypeScript UI; FastAPI/Pydantic API; PostgreSQL metadata; Redis/Celery jobs; encrypted filesystem or S3-compatible evidence storage. Raw logs remain in SIEM. OIDC provider for authentication; server-side role and lab checks. Connectors use checkpoints, bounded retries, dead-letter queue and idempotency keys. Store source event IDs and original timestamps.
## Reliability
At-least-once ingestion with unique source identifiers; transactional outbox for actions; connector health based on last successful request; stale data marked. Back up database and evidence manifests; test restoration. Use OpenTelemetry and Prometheus without sensitive labels.
## Decisions
Docker Compose first; VMs for AD/endpoints; Terraform for optional cloud; Kubernetes deferred until justified. One SIEM initially; adapters for others. Existing CloudSentinel/IdentitySentinel integrations optional and contract-tested; no assumed compatibility.
