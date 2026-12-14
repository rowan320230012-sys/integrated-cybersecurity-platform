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
