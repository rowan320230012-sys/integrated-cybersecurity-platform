# Test report: M01

Run on 2026-12-26 on `main` plus the changes listed in `RTM.md`.

## Automated tests
Command: `python -m pytest -q` Result: **37 passed**.

| File | Tests | What it proves |
|---|---|---|
| `test_assets.py` | 5 | API-01 returns exactly the SRS fields; filter by tier; one asset; errors; p95 under 500 ms |
| `test_exercises.py` | 4 | 401 without a key, 403 for the wrong role; run created, read, closed and audited; bad input is 422; tags found and then removed |
| `test_findings_incidents.py` | 6 | finding stored once; bad findings refused; SARIF accepted, invalid SARIF refused; incident metrics, duplicate and update; incident rules; late events ordered |
| `test_notify_and_views.py` | 2 | GRC notification survives an outage and is retried; workspace page and role endpoint |
| `test_audit_chain.py` | 7 | chain valid with roles; changed row and removed row found; writes from threads; keyed chain; old database upgraded; key added later or removed |
| `test_incident_patch_fields.py` | 6 | optional patch fields accepted, refused when inconsistent; older stored incidents still count as identical repeats; update stamps `updated_at` |
| `test_usage_and_runs.py` | 4 | usage per module and role, admin only; call budget gives 429 and admin is exempt; runs listed newest first |
| `test_team_contract.py` | 3 | recovery fields present; recovery longer than MTD refused; accounts are synthetic and point to real assets |

## Gate 2 exchange (`scripts/smoke_gate2.py`)
7 of 7 steps passed: API-01 read (200), start run (201), post finding (201), same finding again ignored (200), unverified finding refused (422), post incident (201), timeline (200) with finding then incident.

## Chaos check (`scripts/chaos.py`)
| Check | Result |
|---|---|
| 30 deliveries (shuffled, each sent 3 times) created exactly 10 records | PASS |
| Records stored in event-time order | PASS |
| Malformed JSON returns 422 | PASS |
| API-01 p95 latency (limit 500 ms) | PASS, 3.1 ms in this run |
| 100 writes at the same moment all accepted | PASS |
| Audit log still one unbroken chain after them (114 rows) | PASS |

The same smoke (7 of 7) and chaos (6 of 6) runs passed on PostgreSQL 16 (a local test cluster, not the Docker one) and on SQLite. An older database with an unsealed `audit_log` was upgraded automatically at start and reported `before_chain: 3`.

## Docker
`docker compose up -d --build --wait` builds and both containers (app and PostgreSQL) report healthy. The Gate 2 exchange passes inside Docker. GitHub runs the same start on every pull request.

## Browser check of the Workspace page
Opened with each role's key in a browser: each role sees only its own sections; wrong key shows an error; search, sorting, empty tables, sign out and the phone layout work; no browser errors.

## Audit log attack and race tests
- A row edited directly in the database: the check reports the first bad row, and the Workspace shows a red banner. A row removed from the middle: found.
- Race: 200 parallel writes on PostgreSQL with the lock switched off broke the chain at row 2; with the lock on it stayed valid. On SQLite the database itself serializes writers, so the thread test passes even without the lock; the PostgreSQL run is the real proof.
- Not detected, by design: rows deleted from the end.

## Not tested
Load beyond a few hundred requests; real Red, Blue and GRC code calling the API; the full pytest suite on PostgreSQL (tests use SQLite); several server processes at once (the write lock covers one process); the new Docker image (rebuild with `docker compose up -d --build --wait` and run the Gate 2 exchange to confirm).
