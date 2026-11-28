# Architecture Diagrams

Diagrams reflect `ARCHITECTURE.md` and `LAB_SETUP.md`. Components marked *planned* are not deployed in this build.

## System context

```mermaid
flowchart LR
  subgraph Targets["Target network 10.77.30.0/24 (planned)"]
    E[Windows / Linux / AD endpoints]
  end
  subgraph Monitoring["Monitoring network 10.77.20.0/24 (planned)"]
    W[Wazuh manager]
    N[Zeek / Suricata]
  end
  subgraph Mgmt["Management network 10.77.10.0/24"]
    A[FastAPI service]
    D[(PostgreSQL / SQLite)]
    U[Dashboard]
    G[Approval gate]
    X[Lab action executor]
  end
  E --> W
  N --> W
  W -->|read-only, TLS| A
  A --> D
  U --> A
  A --> G --> X
```

## Response safety sequence

```mermaid
sequenceDiagram
  participant R as Responder
  participant API as API
  participant AP as Approver
  participant W as Worker
  R->>API: POST /actions (Idempotency-Key)
  API-->>R: 201 pending, parameter_hash
  AP->>API: POST /approve (hash)
  API-->>AP: 200 approved (self-approval rejected 403)
  R->>API: POST /execute
  API->>W: outbox job
  W->>W: recheck scope, expiry, heartbeat, emergency stop
  W-->>API: completed or fail-closed
```

## Data model (lab-scoped core)

```mermaid
erDiagram
  LABS ||--o{ MEMBERSHIPS : has
  LABS ||--o{ ASSETS : scopes
  LABS ||--o{ CASES : scopes
  CASES ||--o{ EVIDENCE : holds
  EVIDENCE ||--o{ CUSTODY : logs
  CASES ||--o{ ACTIONS : requests
  ACTIONS ||--o| APPROVALS : receives
  ACTIONS ||--o{ OUTBOX : queues
```

## Delivery pipeline

```mermaid
flowchart LR
  C[Commit] --> L[Lint and tests]
  L --> M[Alembic up/down]
  M --> S[Secret and vulnerability scan]
  S --> B[SBOM]
```
