# Shared conventions (DRAFT - needs sign-off from the Red, Blue and GRC owners)

| Topic | Proposal |
|---|---|
| IDs | UUID v4 strings |
| Time | ISO-8601 UTC with `Z`, e.g. `2026-12-01T10:00:00Z` |
| Field names | `snake_case` |
| Durations | `mtd_minutes`, `rpo_minutes`; `mttd_sec`, `mttc_sec`, `mttr_sec` |
| criticality_tier | 1 mission-critical, 2 high, 3 medium, 4 low |
| asset_type | web_app, api, llm_chatbot, windows_server, windows_ad_server, linux_host, firewall, database, mobile_backend |
| severity | critical, high, medium, low, info |
| attack_stage | recon, initial_access, exploitation, post_exploitation |
| containment_status | pending_approval, executed, rejected, failed |

## Questions to answer before the freeze
1. GRC: the SRS rule is RTO + WRT <= MTD (M12-01). Should the registry also store `rto_minutes` and `wrt_minutes`?
2. Red and Blue: which of these hosts will you really run, and on which IPs and ports?
3. Blue: where exactly are the exercise tags stripped before ML feature extraction?
