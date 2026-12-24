# Database

PostgreSQL is the main database, SQLite a simple fallback (ADR 0002). Tables are created only by the Alembic migrations in `migrations/versions/`. A test fails if the models and the migrations differ.

```mermaid
erDiagram
  risks ||--o{ risk_assessments : "history"
  risks ||--o{ risk_findings : ""
  findings ||--o{ risk_findings : ""
  risks ||--o{ risk_incidents : ""
  incidents ||--o{ risk_incidents : ""
```

| Table | One row is | Notes |
|---|---|---|
| `risks` | A risk register entry | `asset_id` is checked in code against `fixtures/assets.json`, not by the database |
| `risk_assessments` | One result of a calculation | `inputs` holds what the person chose, `result` holds every step. `residual_level` is empty for rows made before migration 0004 |
| `findings` | A verified Red finding | `data` is the full message. Same ID with other content is refused |
| `incidents` | The newest known state of a Blue incident | `data` is the full message. Updated when the incident changes |
| `risk_findings`, `risk_incidents` | A link between a risk and its evidence | |
| `bia_assessments` | Recovery times chosen for an asset | Append-only in the code. CHECK constraints refuse RTO + WRT > MTD and invalid minutes. An asset without a row uses the times in `fixtures/assets.json` |
| `audit_log` | Who (role) did what, when, in which request | `entity_id` is a risk, finding, incident or asset ID |

- The newest `risk_assessments` row is the current level. There is no separate copy that could disagree.
- `risk_assessments`, `bia_assessments` and `audit_log` are append-only **in the code**. The database does not enforce it.
- Times are stored in UTC.
- Changes to risks on one asset run one at a time (PostgreSQL advisory lock), so events that arrive together see each other.
- `alembic_version` belongs to Alembic. `GET /health` shows the current migration.
