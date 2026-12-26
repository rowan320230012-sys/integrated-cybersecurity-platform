# Open questions: M01

| # | Question | Who decides | Why it matters | Current choice |
|---|---|---|---|---|
| 1 | Do Red, Blue and GRC accept the field names in `conventions.md`? | All five members | Schema freeze (DEP-01): changing names later breaks every part | M01's proposal is in use |
| 2 | The SRS says OpenAPI 3.0, our file is 3.1. Does it matter? | Instructor | Format of the contract that is graded | 3.1 (FastAPI default) |
| 3 | Asset addresses are 10.10.x.x but the Red allowlist allows only localhost and Docker lab ranges. Which is used in the demo? | Red owner and team | Red must not attack anything outside the allowed range | Not settled |
| 4 | Does the incident format need a patch result? The GRC part records patch results by hand because the format has none. | Blue and GRC owners | Lets verified patches lower residual risk automatically | Added as **optional** fields (`related_finding_ids`, `patch_status` verified or failed, `patch_verified_at`, `personal_data_affected`, `updated_at`), as Member 5 asked. Waiting for Members 3 and 5 to approve |
| 5 | Does the course require a named company scenario? | Instructor | Report and canvas wording | Invented online payments company |
| 6 | Who writes the SRS document and the business canvas? | Team | They are part of the report grade and nobody has them | Member 1 drafted `docs/SRS.md` and `docs/BUSINESS_CANVAS.md`. Everyone must complete their module part and check the **TEAM TO CONFIRM** items |
| 7 | Must Blue call `strip_tags` before any ML step, and how will we show it? | Blue owner | No-cheating rule (DEP-02) | Helper exists, not checked |
| 8 | Do we do single sign-on and a tamper-evident log (E04)? | Team | Bonus points, extra work | Tamper-evident log done. Single sign-on not done: decide if it is worth the time |
| 9 | The audit key `AUDIT_HMAC_KEY` seals the log. If it is changed or lost, old rows show as altered. Who keeps a copy? | Member 1 | Verification of old evidence | Kept in `.env`, never committed. Never change it after the first run |
| 10 | Newest rows deleted from the audit log are not detected. Do we write down the latest seal (`head_seal`) before the demo? | Team | Honest limit of any hash chain | Not done |
