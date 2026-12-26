# Shared conventions v1.0 (proposed freeze)

Proposed by M01 on 2026-12-14. Not yet approved by the Red, Blue and GRC owners: send changes before you start coding.

| Topic | Proposal |
|---|---|
| IDs | UUID v4 strings |
| Time | ISO-8601 UTC with `Z`, e.g. `2026-12-01T10:00:00Z` |
| Field names | `snake_case` |
| Durations | `mtd_minutes`, `rpo_minutes`, `rto_minutes`, `wrt_minutes`; `mttd_sec`, `mttc_sec`, `mttr_sec` |
| criticality_tier | 1 mission-critical, 2 high, 3 medium, 4 low |
| asset_type | web_app, api, llm_chatbot, windows_server, windows_ad_server, linux_host, firewall, database, mobile_backend |
| severity | critical, high, medium, low, info |
| attack_stage | recon, initial_access, exploitation, post_exploitation |
| containment_status | pending_approval, executed, rejected, failed |

## Decisions (proposed)
1. The 12 hosts and IPs in `fixtures/assets.json` are the lab plan. Red and Blue may run only some of them.
2. Finding and incident fields are those in `fixtures/` and `openapi.json`.
3. Assets store `rto_minutes` and `wrt_minutes`; RTO + WRT <= MTD is enforced. The values are invented; GRC may change them.
4. Blue calls `strip_tags()` before any rule or ML feature extraction.
5. GRC reads with GET requests first; webhooks (`GRC_URL`) can be added later.
6. Integrated tests run on one laptop.
7. First joint test: date to be agreed once each part can send one message.
8. Scenario: an invented online payments company (see `scenario.md`).
9. Standalone first: each subject must work completely alone with sample files from `fixtures/`, because each is graded on its own. The shared formats are used from the start (interoperability is graded in every course). Integration through this API is added after each part works alone and never at the cost of finishing it (SRS A-04).
10. Incidents may carry optional fields: `related_finding_ids` (list of finding UUIDs), `patch_status` (`verified` or `failed`), `patch_verified_at` (UTC, not before `detected_at`, needs `patch_status`), `personal_data_affected` (true or false), `updated_at` (set by the server on each update; readers keep the newest). Senders that do not know them leave them out. Requested by Member 5; Members 3 and 5 must approve.
