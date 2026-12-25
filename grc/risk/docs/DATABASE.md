# Database

PostgreSQL is the main database, SQLite a simple fallback (ADR 0002). Tables are created only by the Alembic migrations in `migrations/versions/`. A test fails if the models and the migrations differ.

```mermaid
erDiagram
  risks ||--o{ risk_assessments : "history"
  risks ||--o{ risk_findings : ""
  findings ||--o{ risk_findings : ""
  findings ||--o{ patch_checks : "retests"
  risks ||--o{ risk_incidents : ""
  incidents ||--o{ risk_incidents : ""
  risks ||--o{ treatments : ""
  treatments ||--o| approvals : "only accept"
  risks }o--o{ safeguards : "effects (JSON)"
  safeguards }o--o{ optimizations : "snapshot (JSON)"
  risks ||--o{ risk_controls : "control_id"
  vendors ||--o{ vendor_slas : "history"
  vendors ||--o{ sla_measurements : ""
  incidents ||--o{ breach_cases : "optional"
  breach_cases ||--o{ breach_events : "history"
  incidents ||--o{ after_action_reviews : "versions"
```

| Table | One row is | Notes |
|---|---|---|
| `risks` | A risk register entry | `asset_id` is checked in code against `fixtures/assets.json`, not by the database |
| `risk_assessments` | One result of a calculation | `method` says which of the six methods was used; no new table was needed for them. `inputs` holds what the person chose, `result` holds every step. `residual_level` is empty for rows made before migration 0004 |
| `findings` | A verified Red finding | `data` is the full message. Same ID with other content is refused |
| `incidents` | The newest known state of a Blue incident | `data` is the full message. Updated when the incident changes |
| `patch_checks` | One retest of a finding after a patch | The latest `checked_at` counts. A CHECK constraint allows only `verified` and `failed` |
| `risk_findings`, `risk_incidents` | A link between a risk and its evidence | |
| `compliance_exports` | One copy of the compliance part's file | Only the fields we use. The newest counts |
| `risk_controls` | A control linked to a risk by a person | `control_id` belongs to the other part, so the database cannot check it. Removing a link deletes the row; the audit log keeps both actions |
| `bia_assessments` | Recovery times chosen for an asset | Append-only in the code. CHECK constraints refuse RTO + WRT > MTD and invalid minutes. An asset without a row uses the times in `fixtures/assets.json` |
| `treatments` | What is done about a risk | An acceptance has no status here: its state is the state of its approval |
| `approvals` | A risk acceptance or a policy exception | A CHECK constraint refuses a decision without role `ciso`, name, reason, time and seal |
| `safeguards` | Something that could treat risks, with cost and expected inputs | Never edited or deleted, only retired. `effects`, `requires` and `excludes` are JSON lists of IDs, checked in code |
| `optimizations` | One optimizer run | `result` is a full snapshot. A CHECK constraint refuses `total_cost` above `budget` |
| `business_services` | Something the business offers, with its MTD and systems | Never edited, only retired |
| `recovery_plans` | One version of an asset's plan | The newest counts. The result is calculated at every view; `status_then` is the result when saved |
| `site_reviews` | One comparison of alternate sites | Full snapshot |
| `vendors`, `vendor_slas` | A vendor, and one version of its contract | The newest SLA counts. Gaps are calculated at every view |
| `sla_measurements` | Downtime of a vendor in one period | One row per vendor and period |
| `breach_cases`, `breach_events` | A possible breach, and what happened to it | Deadlines are never stored: they are calculated from the facts. Each duty is reported once (UNIQUE) |
| `csirt_assignments` | A person in a CSIRT role | The newest counts |
| `after_action_reviews` | One version of a review | A CHECK constraint refuses a signature without role `ciso`, name, reason, time and seal |
| `audit_log` | Who (role) did what, when, in which request | `entity_id` is a risk, finding, incident, asset, treatment, approval, safeguard, optimization, service, vendor, breach case, review or compliance copy ID. For a control link it is the risk, and the action names the control. A CSIRT role has a fixed ID made from its name |

- The threat model (M10-02) is calculated from the asset file each time and not stored. A suggestion is stored only when a person adds it as a risk.
- The newest `risk_assessments` row is the current level. There is no separate copy that could disagree.
- `risk_assessments`, `bia_assessments`, `patch_checks`, `optimizations`, `audit_log` and the history tables of M12 are append-only **in the code**. The database does not enforce it.
- Times are stored in UTC.
- Changes to risks on one asset run one at a time (PostgreSQL advisory lock), so events that arrive together see each other.
- `alembic_version` belongs to Alembic. `GET /health` shows the current migration.
