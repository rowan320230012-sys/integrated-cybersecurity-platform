# Architecture

```mermaid
flowchart LR
  Red -->|API-02 runs, API-03 findings| API[M01 shared API]
  Blue -->|API-04 incidents| API
  Red -->|API-01 assets| API
  Blue -->|API-01 assets| API
  API --> DB[(PostgreSQL)]
  API -->|webhooks with retry| GRC
  GRC -->|API-01, polling, audit| API
```

## Data model

```mermaid
erDiagram
  ASSET ||--o{ FINDING : has
  ASSET ||--o{ INCIDENT : has
  EXERCISE_RUN |o--o{ FINDING : groups
  EXERCISE_RUN |o--o{ INCIDENT : groups
  FINDING ||--o{ OUTBOX : notifies
  INCIDENT ||--o{ OUTBOX : notifies
  ASSET { uuid asset_id PK
    string hostname
    int criticality_tier
    int mtd_minutes
    int rpo_minutes }
  EXERCISE_RUN { uuid run_id PK
    string status }
  FINDING { uuid finding_id PK
    uuid asset_id
    uuid run_id
    json data }
  INCIDENT { uuid incident_id PK
    uuid asset_id
    uuid run_id
    json data }
  OUTBOX { int id PK
    string kind
    int attempts }
  AUDIT_LOG { int id PK
    string role
    string action }
```

Assets live in `fixtures/assets.json`, not in a database table, so the asset links are checked by the code.
