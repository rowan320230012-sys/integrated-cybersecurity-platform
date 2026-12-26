# Oral defense notes: check each answer against the code

| Question | Short answer | Where to look |
|---|---|---|
| Why UUIDs and UTC? | IDs never clash between teams; times compare correctly | `shared/models/` |
| How is API-01 fast? | Registry is read once and kept in memory | `shared/services/asset_registry.py` |
| How are unverified findings rejected? | `verified` must be true and a method given, else 422 | `shared/routers/findings.py`, `parse` |
| Same incident sent twice? | Identical: 200, no new row. Different: 409 | `shared/routers/incidents.py` |
| Events out of order? | Stored and listed by `detected_at`; polling uses arrival time | `shared/services/records.py` |
| Tags kept out of ML? | `strip_tags` removes them; Blue must call it | `shared/tagging.py` |
| GRC is down? | Outbox row is retried with growing delay | `shared/services/notify.py` |
| MTD, RTO, RPO? | MTD: longest tolerable outage. RTO: target time to restore. RPO: tolerable data loss. RTO + WRT <= MTD, enforced when the registry loads | `shared/models/asset.py` |
| Standalone vs integrated? | Standalone: `GRC_URL` empty, teams use sample files. Integrated: all call one API, `GRC_URL` set | `main.py` |
| No real PII? | All assets and accounts are invented, have no passwords, and accounts are marked synthetic | `fixtures/` |
| How do you know the audit log was not edited? | Each row's seal covers the row before it; `verify` finds the first changed or missing row. Rows deleted from the end are only found if the latest seal was written down | `shared/services/auditlog.py`, `tests/test_audit_chain.py` |
| Why a lock on writes? | On PostgreSQL two writers read the same previous seal and the chain forks; 200 parallel writes broke at row 2 without the lock and stayed valid with it. It covers one process only | `serialize_writes`, `scripts/chaos.py` |
| What if the key `AUDIT_HMAC_KEY` changes? | Old rows then look altered. It must never change after the first run | `docs/adr/0005-tamper-evident-audit-log.md` |
| What does the usage page count? | Calls, errors, p95 and an invented price per API module, in memory. No AI tokens, M01 uses no model | `shared/services/meter.py` |
| What does the Traceability view show? | For one run: assets targeted, findings, incidents with the explanation, containment and patch, in time order. Residual risk and the after-action report come from GRC | Workspace, `shared/routers/timeline.py` |
