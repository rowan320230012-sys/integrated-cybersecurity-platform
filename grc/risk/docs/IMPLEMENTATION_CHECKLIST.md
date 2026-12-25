# Implementation checklist

A box is ticked only after the code ran and its tests passed. Requirement details are in `RTM.md`.

## Stage 0: setup
- [x] Documents analysed, RTM, open questions, fixture review
- [x] Shared fixtures load and validate

## Stage 1a: foundation (no scoring)
- [x] FastAPI app, settings, health check
- [x] SQLAlchemy models: `risks`, `audit_log`
- [x] Alembic migration `0001`, up and down
- [x] Pydantic schemas: unknown fields and invalid input refused
- [x] CISO and admin roles only; creation is audited
- [x] Tests on SQLite and PostgreSQL
- [x] Member 5 approves moving to M10

## Stage 1b: first method (M10-01, NIST part)
- [x] NIST SP 800-30 tables G-5, I-2 and I-3 copied from the official PDF; 55 entries checked by `scripts/verify_nist_tables.py`
- [x] Assessment history (append-only in code), migration `0002`

## Stage 2: M10-03 (P0)
- [x] Verified finding raises inherent risk; repeats and unverified findings handled
- [x] Matching by asset and STRIDE category; a CISO can link other findings by hand
- [x] Screens for stages 1 and 2: sign-in, register, assessment, before/now, findings, methods, audit log
- [ ] Team confirms the rule in `config/evidence_rules.json` (Q8a)

## Stage 3: M10-04 (P0)
- [x] Executed containment lowers residual risk; inherent risk stays; before/after shown
- [x] Updates to a known incident applied; repeats and older versions ignored
- [x] Matching by asset and ATT&CK ID through a linked finding; a CISO can link others by hand
- [x] A containment stops counting when the same attack is proven again later (Q12)
- [x] Verified patch lowers residual risk; the retest is recorded by hand
- [ ] Patch result arrives from Blue automatically (blocked: M01's incident has no patch result, Q9)
- [x] Member 5 approved the patch rule (Q15)
- [ ] Team confirms the patch rule (Q15)
- [ ] Team confirms the containment rule (Q8b) and Q12

## Review of stages 0 to 3
- [x] Compared with the original documents; one PostgreSQL bug found and fixed
- [x] Asset inventory screen
- [x] `DATABASE.md`, `TEST_REPORT.md`, `DEFENSE_NOTES.md`, `openapi.json`

## Stage 4: M12-01 (P0)
- [x] `RTO + WRT <= MTD` in the code and as a database constraint; RPO separate
- [x] Invalid input refused; a plan that breaks the rule is never saved, and the attempt is audited
- [x] BIA screen and history per asset

## Stage 5: M11-03 (P0) and M11-01
- [x] Mitigate, Transfer, Avoid, Accept: own required fields and states, for every risk
- [x] Acceptances and policy exceptions stay `PENDING_CISO_APPROVAL` until the CISO signs; also a database constraint
- [x] Name, reason and HMAC seal; a later change is shown and the decision is no longer in force
- [ ] Team or instructor confirms what counts as a signature (Q3) and who owns policy exceptions (Q2)

## Stage 6: M11-02
- [x] Safeguards with cost, expected inputs, `requires` and `excludes`
- [x] Budget optimizer checked against brute force (60 random cases, and every budget of one case)
- [x] Reasons for chosen and rejected safeguards, run history, audit, screens
- [x] Start treatments from a chosen plan, without doubles, after a check that the plan is still current
- [x] Member 5 approved how risk reduction is measured (Q16)
- [ ] Team confirms it (Q16)
- [ ] Instructor says what "ROI" means (Q10)

## Stage 7: M10-01 (other methods) and M10-02
- [x] OCTAVE Allegro, CRAMM, MEHARI, EBIOS RM and ISO 27005; 494 entries compared with the PDFs by `scripts/verify_method_tables.py`
- [x] Findings, containments, history and screens work with every method
- [x] SPOF and STRIDE from the asset graph, with a link to add a risk
- [ ] Official CRAMM matrix and full ISO 27005 text (Q7)
- [ ] Instructor says whether M10-02 needs an AI model (Q5)
- [x] Member 5 approved the evidence rules of the five new methods (Q14)
- [ ] Team confirms them (Q14)

## Stage 8: M12-02, M12-03, M12-04
- [x] Business services and criticality of the systems behind them
- [x] Recovery plans checked against MTD, RTO, WRT and RPO; site recommendation with "No feasible site"
- [x] Vendors, SLA gaps, wording scan, uploaded files, measured downtime
- [x] GDPR and Egypt PDPL clocks from the text of the law, CSIRT matrix and escalation
- [x] After-Action Review from stored facts, CISO signature with seal, PDF and JSON
- [ ] A person with legal knowledge confirms the laws, weekend and holidays (Q17)
- [ ] Member 5 and the team confirm Q4 targets, Q18, Q19 and Q20

## Stage 9: release
- [x] Screens for all stages
- [x] React interface: 14 pages over the API (ADR 0006)
- [x] Both GRC parts at one address, with one sign-in and one menu (ADR 0007)
- [x] Dockerfile, and services for risk and compliance in `docker-compose.yml`
- [x] `docker compose up` with PostgreSQL, on GitHub (PR 15)
- [x] The same on the laptop, with the React screens served (2026-12-25)
- [x] Chaos tests against a real server process
- [x] Risk dashboard, and a demo story in `scripts/demo_data.py`
- [x] Timeline of one risk (the risk side of E07-01, not all of it)
- [x] Draft of the report section: `REPORT_SECTION.md` (Member 5 must put it in own words)

## Stage 10: Integrated Mode (needs the team's agreement)
- [x] Read controls and gaps from the compliance part, and link them to risks (tried with both parts running)
- [x] Give findings, incidents, risks and signed exceptions to the compliance part (tried with both parts running)
- [x] Give the advice of after-action reviews to the compliance part, shown on its Policies page
- [ ] Member 4 confirms which policy each advice belongs to (Q23)
- [ ] Member 4 confirms both file formats (Q22)
- [ ] Member 5 and the team decide whether a failing control changes a risk (Q21)
- [x] The link inside Docker, both directions, run on the laptop (2026-12-25)
- [ ] Live data from M01
