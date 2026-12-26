# Implementation checklist: M01

A box is ticked only after the code ran and its tests passed. Details per requirement are in `RTM.md`.

## Stage 0: setup
- [x] SRS read; team split agreed
- [x] Repository, branch rules, pull request template, secret scan in CI
- [x] Docker files and GitHub check that builds and starts the stack

## Stage 1: shared data (M01-01)
- [x] 12 synthetic assets with owner, tier, MTD, RPO, RTO, WRT, zone, dependencies
- [x] RTO + WRT must not exceed MTD, checked when the registry loads
- [x] 8 invented accounts, no passwords, marked synthetic
- [x] Online payments company scenario written down (`scenario.md`)

## Stage 2: the four APIs (M01-02 to M01-05)
- [x] API-01 asset profile, with filter by tier and details endpoints
- [x] API-02 exercise runs; tags added and removed by `shared/tagging.py`
- [x] API-03 findings, JSON and SARIF 2.1.0; unverified and malformed refused with 422
- [x] API-04 incidents; repeat ignored, different repeat refused (409), updates applied
- [x] Late events kept and listed by event time; timeline per run
- [x] Notifications to GRC retried after an outage (outbox)

## Stage 3: roles and audit (M01-06)
- [x] Four API keys and roles; 401 without a key, 403 for the wrong role
- [x] Every create, update and close writes an audit row
- [x] Workspace page with a view for each role (same look as the GRC part)

## Stage 4: proof
- [x] 37 automated tests pass
- [x] Gate 2 exchange (API-01, 03, 04) passes locally and in Docker
- [x] Chaos check passes (duplicates, order, bad input, speed)
- [x] Docker start passes in GitHub checks

## Stage 5: extras (bonus items)
- [x] Optional patch fields in the incident format (E-asks from Member 5); old stored incidents still count as identical repeats
- [x] Tamper-evident audit log with a check endpoint and a result banner in the Workspace (E04-01)
- [x] Write lock, proved on PostgreSQL with 100 and 200 parallel writes
- [x] Usage metering, synthetic cost, optional hourly budget, admin Usage page (E05-01)
- [x] Traceability view and `GET /api/v1/exercises` (E07-01, M01 part)
- [x] SRS draft and business canvas draft (`SRS.md`, `BUSINESS_CANVAS.md`)

## Not done yet
- [ ] Other owners approve the field names in `conventions.md` (DEP-01)
- [ ] Members 3 and 5 approve the optional incident fields
- [ ] Tested together with the real Red, Blue and GRC code
- [ ] Single sign-on simulation (E04, bonus)
- [ ] Members 2 to 5 complete their parts of `SRS.md` and agree the **TEAM TO CONFIRM** items
- [ ] Write down the latest audit `head_seal` before the demo
- [ ] Demo video, report ADRs and defense practice
