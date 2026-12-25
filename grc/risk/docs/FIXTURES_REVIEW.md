# Review of the shared fixtures and formats

Read from `main` at `f7d7e9d`. Nothing in `shared/`, `fixtures/` or `main.py` was changed.

## What is usable now
- `assets.json`: 12 assets, 12 dependency links, no broken links. All have MTD, RPO, RTO and WRT.
- `finding_sample.json` and `findings_sample.sarif`: one finding each, on `web-portal-01`.
- `incident_sample.json`: one incident on the same asset, containment `executed`, not resolved.
- `identities.json`: 8 invented accounts. None has the role CISO or risk owner.

## Points that affect the design

1. **An incident changes under the same ID.** M01's PATCH sends the whole incident to GRC again with the same `incident_id` (`shared/routers/incidents.py`). The advice "ignore repeats by ID" is therefore only safe for identical content. If we ignored every known ID, we would lose containment updates and M10-04 would fail.
2. **No version or update time in the payload.** If an old delivery is retried after a newer one, we cannot tell which is newer from the message alone.
3. **The model accepts `verified: false`.** The refusal is in M01's router, not in the `Finding` model. Our own code must refuse unverified findings.
4. **No patch result.** `Incident` has containment only, although M10-04 also names patching.
5. **No link between incident and finding.** Only `asset_id`, `exercise_run_id` (null in the samples) and `mitre_attack_id` are common.
6. **Unknown fields are refused** (`extra="forbid"`). New fields need a change in M01 before anyone can send them.
7. **The two sample findings describe the same weakness** under different IDs. Matching by ID alone would count it twice.
8. **No personal-data flag**, so a breach clock cannot start from an incident automatically.
9. **Recovery times and dependencies.** `payments-api-01` has an MTD of 60 minutes but depends on `db-linux-01`, whose RTO + WRT is 90. Each asset passes the SRS rule alone. The SRS does not ask for a check across dependencies.

## Defined by M01
Response times (`metrics_and_warnings` in `shared/routers/incidents.py`):

| Field | From | To |
|---|---|---|
| `mttd_sec` | `first_event_at` | `detected_at` |
| `mttc_sec` | `detected_at` | `contained_at` |
| `mttr_sec` | `detected_at` | `resolved_at` |
