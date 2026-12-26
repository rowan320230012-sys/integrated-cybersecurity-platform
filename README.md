# Integrated Red, Blue and GRC Platform: M01 Shared Infrastructure

**Member 1. Module M01: Shared Enterprise Context, Identity and Cross-Course API Gateway** (CNC 418 / 411 / 419, Fall 2026).

> **Status: M01-01 to M01-06 done and tested, plus parts of the bonus items E04, E05 and E07.** The synthetic company, the four shared APIs, exercise tags, four roles, an audit log and role views all run, locally and in Docker. What is not done is listed under [Known limits](#known-limits). Progress by requirement: [`docs/IMPLEMENTATION_CHECKLIST.md`](docs/IMPLEMENTATION_CHECKLIST.md). Requirement to code to test: [`docs/RTM.md`](docs/RTM.md).

Everything here is synthetic. The company is an invented **online payments company** (web portal, payments API, mobile backend, AI chatbot, Windows domain, Linux servers, database, firewall, SIEM). See [`docs/scenario.md`](docs/scenario.md).

## Standalone first, integration last
Red, Blue and GRC are each built and defended on their own, using the sample files in `fixtures/` and the shared formats. This shared API is the integration step. It is added after each part works alone and never at the cost of finishing it. Using these files and models does not require starting this server.

## What it provides

| Feature | What | Where |
|---|---|---|
| M01-01 | 12 synthetic assets (tiers 1 to 4), 8 invented accounts, no real personal data | `fixtures/assets.json`, `fixtures/identities.json` |
| M01-02 | `GET /api/v1/assets/profile` (API-01), under 500 ms | `shared/routers/assets.py` |
| M01-03 | Exercise runs and the `X-Exercise-Run-ID` / `X-Attack-Stage` tags (API-02) | `shared/routers/exercises.py`, `shared/tagging.py` |
| M01-04 | `POST /api/v1/findings` for JSON and SARIF 2.1.0 (API-03); unverified findings refused | `shared/routers/findings.py`, `shared/services/sarif.py` |
| M01-05 | `POST` and `PATCH /api/v1/incidents` (API-04) with times to detect, contain and recover | `shared/routers/incidents.py` |
| M01-06 | Four roles by API key, audit log, a view for each role | `shared/services/auth.py`, `shared/web/workspace.html` |
| Extra | Notifications to GRC with retry (outbox), timeline per run | `shared/services/notify.py`, `shared/routers/timeline.py` |
| E04-01 (part) | Tamper-evident audit log: each row sealed with the row before it; `GET /api/v1/admin/audit/verify` finds a changed or removed row. No single sign-on | `shared/services/auditlog.py` |
| E05-01 (part) | Usage, errors, p95 and a synthetic cost per API, optional hourly budget per role; admin page "Usage" | `shared/services/meter.py` |
| E07-01 (M01 part) | Workspace "Traceability": one run from asset to incident and patch | `shared/web/workspace.html` |

## Run it

**With Python**
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
python scripts/make_env.py
uvicorn main:app --reload
```
**With Docker**
```
python scripts/make_env.py
docker compose up -d --build --wait
docker compose down        # to stop
```
Then open:
- `http://127.0.0.1:8000/workspace`: sign in with a key from `.env` and see the view for that role
- `http://127.0.0.1:8000/docs`: try every call (use the key in the lock button)

`make_env.py` creates `.env` with random keys, including `AUDIT_HMAC_KEY` (it adds missing keys to an older `.env` and never changes existing ones). **Never commit `.env`.** Do not show the keys on screen or in the demo video.

## Roles
| Key in `.env` | Role | Can do |
|---|---|---|
| `RED_API_KEY` | Red Operator | read data, start and close runs, post findings |
| `BLUE_API_KEY` | SOC Analyst | read data, post and update incidents |
| `GRC_API_KEY` | CISO / Risk Owner | read data, read and check the audit log |
| `ADMIN_API_KEY` | Administrator | everything above, and the usage numbers |

Full table: [`docs/rbac.md`](docs/rbac.md).

## Check that it works
```
python -m pytest -q               # 37 tests
python scripts/smoke_gate2.py     # Gate 2 exchange, server must be running
python scripts/chaos.py           # duplicates, ordering, bad input, speed; server must be running
```
Results: [`docs/TEST_REPORT.md`](docs/TEST_REPORT.md). GitHub also runs the tests, a secret scan and a Docker start on every pull request.

## Folders
| Path | Content |
|---|---|
| `main.py` | the app: routes, health, role view |
| `shared/models/` | formats for assets, findings, incidents (the shared contract) |
| `shared/routers/` | the endpoints |
| `shared/services/` | keys and roles, asset registry, records, SARIF, notifications |
| `shared/tagging.py` | add and strip exercise tags |
| `shared/web/` | the Workspace page |
| `fixtures/` | the synthetic company and sample findings and incident |
| `scripts/` | key creation, Gate 2 check, chaos check |
| `tests/` | 37 automated tests |
| `docs/` | architecture, data rules, roles, scenario, decisions (`adr/`), report and defense notes |
| `grc/`, `red/`, `blue/` | the other members' parts, standalone |

## For the other members
Use `fixtures/`, `shared/models/` and `shared/tagging.py` as files and imports. Do not call this server until the team decides integration has started. How to call it later: [`docs/integration_guide.md`](docs/integration_guide.md). Shared field names: [`docs/conventions.md`](docs/conventions.md).

## Known limits
- Keys identify a role only. There is no single sign-on and no per-person accounts (E04).
- The audit log is tamper-evident, not tamper-proof: a changed or removed row is found, but rows deleted from the end are not unless you wrote down the latest seal (`head_seal` in the check). The write lock covers one server process.
- `AUDIT_HMAC_KEY` seals the log. Never change it after the first run, or old rows will look altered.
- Usage numbers live in memory and reset when the server restarts; the price per call is invented.
- Field names in `docs/conventions.md` are M01's proposal. The other owners have not approved them yet.
- The optional patch fields in the incident format are not yet approved by Members 3 and 5 (see `docs/OPEN_QUESTIONS.md`).
- Not yet tested together with the real Red and Blue code.
- The OpenAPI file is version 3.1, the SRS says 3.0 (to confirm with the instructor).

Optional settings in `.env`: `CALL_BUDGET_PER_HOUR` (calls per role per hour, empty means no limit) and `PRICE_PER_1000_CALLS` (synthetic price, default 0.50).

Secret scanning needs gitleaks installed, then `pre-commit install`. To send notifications to GRC, set `GRC_URL` in `.env`.
