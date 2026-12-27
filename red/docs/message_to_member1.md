# Message to Member 1 (M01) — DEP-01 field review from Red

Hi — I built M02–M04 standalone against the shared contract in your handoff. I used your
finding fields exactly as documented, so no change is required for Red to send findings. A
few small confirmations / proposals for the Week-4 schema freeze (DEP-01):

## Confirmed — I use these exactly as documented
`finding_id, exercise_run_id, asset_id, title, description, poc, cwe, stride,
mitre_attack_id, cvss_vector, cvss_score, severity, verified, verification_method,
chain_steps[{step, description}], detected_at`.

My exporter also round-trips them inside SARIF 2.1.0 `result.properties` (as your handoff
specifies). See `red/out/findings_*.sarif`.

## Small proposals (non-blocking)
1. **chain_steps richer shape.** I add optional `request` and `observation` to each step so a
   chained finding is reproducible and maps to a SARIF `codeFlow`. Could the API accept (and
   ignore if unknown) these extra per-step keys? They stay backward-compatible with
   `{step, description}`.
2. **`exploit_status`.** The CNC 418 handout's Red→GRC table lists `exploit_status`
   (e.g. `verified`), which isn't in the M01 finding schema. Can we add it, or should Red fold
   it into `verification_method`? Please pick one for the freeze.
3. **CVSS pair.** I send both `cvss_vector` (starts `CVSS:`) and `cvss_score` (0–10). Confirm
   both are wanted.
4. **OpenAPI 3.1 vs 3.0.** Your handoff notes `docs/openapi.json` is 3.1 while the SRS says
   3.0 — flagging so we resolve it with the instructor before the freeze.

No action needed from you for Red to run standalone. These are just for the frozen contract.
