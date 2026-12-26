# Requirements traceability: M01

Each requirement from the SRS (v2.0) with the code that does it, the test that proves it and the document that explains it.

| ID | Requirement (short) | Priority | Code | Proof | Docs | Status |
|---|---|---|---|---|---|---|
| M01-01 | Synthetic company with assets, owners, tiers 1 to 4, no real personal data | P0 | `fixtures/assets.json` (12 assets: 5 tier 1, 4 tier 2, 2 tier 3, 1 tier 4), `fixtures/identities.json` (8 accounts), `shared/models/asset.py` | `test_team_contract.py` (3 tests) | `scenario.md` | Done |
| M01-02 | `GET /api/v1/assets/profile` with the SRS fields in under 500 ms | P0 | `shared/routers/assets.py`, `shared/services/asset_registry.py` | `test_assets.py` (5 tests, including p95 latency); `chaos.py` | `openapi.json` | Done |
| M01-03 | `X-Exercise-Run-ID` and `X-Attack-Stage` tags across Red traffic and Blue telemetry, never used as an ML feature | P0 | `shared/routers/exercises.py`, `shared/tagging.py` (`tag_headers`, `extract_tags`, `strip_tags`) | `test_exercises.py` (4 tests; includes tags found, then removed) | `adr/0004-exercise-tags.md`, `integration_guide.md` | Done. Blue must call `strip_tags` before ML (team agreement needed) |
| M01-04 | `POST /api/v1/findings` for JSON and SARIF 2.1.0; check schema; refuse unverified findings | P0 | `shared/routers/findings.py`, `shared/services/sarif.py` | `test_findings_incidents.py` (stored once, bad findings, SARIF accepted and invalid SARIF rejected) | `conventions.md` | Done |
| M01-05 | `POST /api/v1/incidents` with alert, explanation, MTTD, MTTC, MTTR and containment status | P0 | `shared/routers/incidents.py` | `test_findings_incidents.py` (metrics, duplicate and update, rules) | `conventions.md` | Done. Optional patch fields added (`patch_status`, `patch_verified_at`, ...), see open question 4 |
| M01-06 | Separate views for Red Operator, SOC Analyst, CISO and Admin, with audited action logs | P1 | `shared/services/auth.py`, `shared/routers/admin.py`, `shared/web/workspace.html` | `test_exercises.py` (401 and 403), `test_notify_and_views.py` | `rbac.md` | Done for keys and roles. No single sign-on |

## Other SRS items M01 touches

| ID | What | Status |
|---|---|---|
| DEP-01 Schema freeze | Formats in `shared/models/` and `docs/openapi.json` | Proposed, not yet approved by the other owners |
| DEP-02 No-cheating rule | Tags can be stripped with `strip_tags`; Blue must prove it uses it | Helper done, Blue side not checked |
| E04-01 RBAC and tamper-evident log | Roles done. Each audit row is sealed with the row before it (`shared/services/auditlog.py`), checked by `GET /api/v1/admin/audit/verify`; proof `test_audit_chain.py` | Partly done: **no SSO** (bonus) |
| E05-01 Metering | Calls, errors, p95 and a synthetic cost per API module (`shared/services/meter.py`), optional hourly budget per role, `GET /api/v1/admin/usage`, Workspace "Usage"; proof `test_usage_and_runs.py` | Partly done: in memory, no AI tokens because M01 uses no model (bonus) |
| E07-01 Traceability timeline | Workspace "Traceability": asset, run, findings, Blue incidents with explanation, containment, patch; `GET /api/v1/exercises` lists runs | M01 part done. Residual risk and after-action report must come from GRC (bonus) |
| E08-01 Chaos resilience | Duplicates, ordering, malformed JSON, GRC outage retry | Done for M01's side (bonus) |
| Rubric 5: SRS, canvas, report, repo | `docs/SRS.md` and `docs/BUSINESS_CANVAS.md` drafted (Members 2 to 5 must complete their parts and the **TEAM TO CONFIRM** items); report section `report_section.md` | Draft |
