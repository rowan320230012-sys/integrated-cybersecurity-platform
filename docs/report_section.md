# M01: Shared Infrastructure and Integration (draft for the team report)

## What it provides
A fake organisation of 12 assets and one REST API used by all three subsystems: asset criticality (API-01), exercise correlation (API-02), verified findings in JSON or SARIF 2.1.0 (API-03), incidents with explanations and response times (API-04), API keys with four roles, an audit log and role views. See `architecture.md`, `openapi.json`, `rbac.md` and `adr/`.

## Data integrity
UUID identifiers, UTC timestamps, unknown fields rejected, HTTP 422 for malformed or unverified input, identical repeats ignored, conflicting repeats refused (409), late events ordered by event time.

## Verification (fill in from your own runs)
| Check | Command | Result |
|---|---|---|
| Automated tests | `python -m pytest -q` | ____ passed |
| Gate 2 exchange | `python scripts/smoke_gate2.py` | ____ |
| Duplicates, ordering, bad input | `python scripts/chaos.py` | ____ |
| API-01 latency p95 (limit 500 ms) | same script | ____ ms |
| Docker build | GitHub check "test" | ____ |

## Limits
Finding and incident fields are not yet agreed by all teams. Integration with the real Red, Blue and GRC services is not yet tested. The registry is a file, the audit log is not tamper-evident, and failed notifications have no dead-letter queue.
