# M01: Shared Infrastructure and Integration (draft for the team report)

## What it provides
A fake organisation of 12 assets and 8 invented accounts, and one REST API used by all three subsystems: asset criticality (API-01), exercise correlation (API-02), verified findings in JSON or SARIF 2.1.0 (API-03), incidents with explanations and response times (API-04), API keys with four roles, an audit log and role views. See `architecture.md`, `openapi.json`, `rbac.md` and `adr/`.

## Data integrity
UUID identifiers, UTC timestamps, unknown fields rejected, HTTP 422 for malformed or unverified input, identical repeats ignored, conflicting repeats refused (409), late events ordered by event time.

## Audit log and metering
Each audit row is sealed with the row before it, so a changed or removed row is found (E04-01). Usage, errors, p95 and a synthetic cost per API are shown to the admin, with an optional hourly budget per role (E05-01). The Traceability view shows one exercise from asset to incident and patch (E07-01).

## Verification
| Check | Command | Result |
|---|---|---|
| Automated tests | `python -m pytest -q` | 37 passed |
| Gate 2 exchange | `python scripts/smoke_gate2.py` | 7 of 7 PASS |
| Duplicates, ordering, bad input, 100 simultaneous writes, audit chain | `python scripts/chaos.py` | 6 of 6 PASS (SQLite and PostgreSQL) |
| API-01 latency p95 (limit 500 ms) | same script | about 3 ms |
| Docker build | GitHub check "test" | PASS |

## Limits
Finding and incident fields, hosts, IPs and recovery values are M01's proposal (`conventions.md`) and are not yet approved by the other owners. Integration with the real Red, Blue and GRC services is not yet tested. The registry is a file, the audit log is not tamper-evident, and failed notifications have no dead-letter queue.
