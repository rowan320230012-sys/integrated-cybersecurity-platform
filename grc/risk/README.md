# GRC Risk (Member 5): M10, M11, M12

**Status: Stage 2 done.** Risk register, audit log, inherent risk based on NIST SP 800-30, and verified Red findings that raise it, with screens for all of these.
The other methods, Blue updates, residual risk, BIA and the optimizer do **not** exist yet. Progress: `docs/IMPLEMENTATION_CHECKLIST.md`.

Runs standalone from the files in `fixtures/` and never calls the M01 server.
All data is synthetic (SRS A-01).

| Path | Content |
|---|---|
| `app/main.py`, `app/config.py` | FastAPI app and settings |
| `app/api/` | Endpoints |
| `app/web/` | Screens (Jinja2) and browser sign-in |
| `app/services/` | Rules, and saving a change with its audit row |
| `app/domain/methodologies/` | Scoring methods: calculation only, no database |
| `config/` | Method tables with their source |
| `app/db/` | SQLAlchemy models and session |
| `app/schemas/` | Pydantic input and output |
| `app/ingestion/fixtures.py` | The only place that reads inputs from other members |
| `migrations/` | Alembic database migrations |
| `scripts/local_postgres.py` | Local PostgreSQL without Docker |
| `docs/` | RTM, checklist, open questions, fixture review, ADRs |

## Set up once
From the repository root, in PowerShell:

```
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r grc/risk/requirements-dev.txt
.venv\Scripts\python.exe scripts/make_env.py
```

`make_env.py` writes random keys to `.env`. Never commit that file. This part uses `GRC_API_KEY` (role `ciso`) and `ADMIN_API_KEY`.

## Run
**Terminal 1**, leave it open:

```
.venv\Scripts\python.exe grc/risk/scripts/local_postgres.py
```

**Terminal 2:** paste the `$env:GRC_DATABASE_URL = ...` line that terminal 1 printed (the port changes at every start), then:

```
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

Open http://127.0.0.1:8005 and sign in with your `GRC_API_KEY`. The screens work with the network off.
The API page, http://127.0.0.1:8005/docs, needs the internet because FastAPI loads its design from there. Press **Authorize** and paste the same key.
Without `GRC_DATABASE_URL` the service uses the SQLite file `grc/risk/grc_risk.db`.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Database reachable and migrated? No key needed |
| `GET /api/v1/assets` | The shared assets, from `fixtures/assets.json` |
| `POST /api/v1/risks` | Create a risk register entry |
| `GET /api/v1/risks`, `GET /api/v1/risks/{risk_id}` | Read entries |
| `GET /api/v1/methodologies` | Methods with their tables and source |
| `POST /api/v1/risks/{risk_id}/recalculate` | Assess a risk; adds a history row |
| `GET /api/v1/risks/{risk_id}/history` | All assessments, newest first |
| `POST /webhooks/finding` | Receive a verified finding. Key: `GRC_WEBHOOK_KEY` if set, or `ADMIN_API_KEY` for a demo |
| `GET /api/v1/findings?unlinked=true` | Findings that match no risk and need a person |
| `POST /api/v1/risks/{risk_id}/findings` | Link a finding by hand |
| `GET /api/v1/audit-log` | Who did what |

## How the NIST-based level is found
1. A person chooses three levels and writes the reason.
2. Table G-5: likelihood of initiation or occurrence x likelihood of adverse impact = overall likelihood.
3. Table I-2: overall likelihood x impact = level of risk.

This is the scoring step only, not the full NIST process. NIST defines no numeric weights here, so none are shown. To compare our tables with the official PDF:

```
.venv\Scripts\python.exe grc/risk/scripts/verify_nist_tables.py path\to\nistspecialpublication800-30r1.pdf
```

## How a finding raises the risk (M10-03)
Our own rule (team assumption, in `config/evidence_rules.json`), not from the SRS or NIST:

1. The finding is linked to risks on the same asset with the same STRIDE category.
2. *Likelihood of adverse impact* becomes Very High, because the exploit was proven. The other two inputs stay.
3. The level is looked up again and saved as a new history row that names the finding.

An identical repeat changes nothing. A risk already at its highest level stays there, and the finding is kept as evidence.

To try it: on the screens, add a risk on `web-portal-01` with stride `information_disclosure`, assess it, then run:

```
.venv\Scripts\python.exe -m grc.risk.scripts.send_sample_finding
```

Open the risk again to see the level before and now.

## Test
```
.venv\Scripts\python.exe -m pytest grc/risk/tests -q
```

Each database test runs on SQLite **and** on a real temporary PostgreSQL.
The repository's automatic check runs only `tests/`, so it does **not** run these tests.
