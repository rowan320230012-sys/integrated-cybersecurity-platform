# Requirement Traceability Matrix: M10, M11, M12

Source: course SRS v2.0. The wording below is a summary; the SRS decides.
Baseline of the shared code: `main` at `f7d7e9d`. On 2026-12-24 `main` was at `8fa9ba1`, with `shared/` and `fixtures/` unchanged.

Status values: `Not started`, `In progress`, `Implemented`, `Verified` (tests ran and passed).
Endpoints and modules of rows marked `Not started` are **planned**. The foundation exists (risk register, audit log), but it completes no requirement by itself. Built so far for M10-01: `GET /methodologies`, `POST /risks/{id}/recalculate`, `GET /risks/{id}/history`. Built for M10-03: `POST /webhooks/finding`, `GET /findings`, `POST /risks/{id}/findings`; tests in `tests/test_findings_api.py`. Built for M10-04: `POST /webhooks/incident`, `GET /incidents`, `POST /risks/{id}/incidents`, `POST /findings/{id}/patch`; tests in `tests/test_incidents_api.py` and `tests/test_patches_api.py`. Built for M12-01: `POST /bia/assess`, `GET /bia`, `GET /bia/{asset_id}/history`. Screens for all are in `app/web/`; tests in `tests/test_pages.py`. Open items (Q) are in `OPEN_QUESTIONS.md`.

## Mandatory features (4 x P0, 7 x P1)

| ID | Pri | Requirement | Rubric | Planned module | Planned endpoint | Acceptance check | Stage | Open | Status |
|---|---|---|---|---|---|---|---|---|---|
| M10-01 | P1 | Selectable scoring: OCTAVE Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST SP 800-30, with visible weights | 419-1 | `domain/methodologies`; tests `test_nist.py`, `test_methods.py`, `test_methods_api.py`, `test_assessments_api.py` | `GET /methodologies`, `POST /risks/{id}/recalculate` | Each method matches values taken from its cited source; weights visible | 1, 7 | Q7, Q14 | Verified standalone. CRAMM has a secondary source only; the criteria for ISO 27005 are ours |
| M10-02 | P1 | AI-assisted SPOF detection on the asset graph and STRIDE classification | 419-1 | `domain/threat_model`; tests `test_threat_model.py` | `GET /threat-models`, `GET /threat-models/spof` | Known graph gives the known SPOFs; all six STRIDE classes handled | 7 | Q5 | Verified standalone with fixed rules. No AI model: whether one is required is open (Q5) |
| M10-03 | **P0** | A verified Red finding raises likelihood/exploitability and recalculates inherent risk | 419-3 | `services/findings`, `domain/methodologies`; tests `test_findings_api.py` | `POST /webhooks/finding` | Risk rises; a repeat has no second effect; an unverified finding is refused | 2 | Q2, Q8a | Verified standalone with the sample finding; delivery from the live M01 server not tested |
| M10-04 | **P0** | A Blue containment or patch outcome recalculates residual risk and shows before/after | 419-3 | `services/incidents`, `domain/methodologies`; tests `test_incidents_api.py`, `test_patches_api.py` | `POST /webhooks/incident`, `POST /findings/{id}/patch` | Only an executed containment or a verified patch lowers residual risk; updates to a known incident are applied; before/after shown | 3 | Q2, Q8b, Q9, Q12, Q15 | Verified standalone. Containment comes from the sample incident; a patch result is recorded by hand. Receiving it from Blue automatically waits for the incident format (Q9) |
| M11-01 | P1 | Mitigate, Transfer, Avoid, Accept workflows for every risk register entry | 419-2 | `services/treatments`; tests `test_treatments.py` | `POST /risks/{id}/treatments`, `POST /treatments/{id}/status` | Each strategy has its own required fields and states | 5 | | Verified standalone |
| M11-02 | P1 | Deterministic optimizer selects the highest risk-reduction portfolio within the budget cap | 419-2 | `domain/optimizer`, `domain/treatment_effect`, `services/optimizer`; tests `test_optimizer.py`, `test_optimizer_api.py` | `POST /safeguards`, `POST /treatments/optimize`, `GET /optimizations`, `POST /optimizations/{id}/treatments` | Equals brute force on small cases; cost never exceeds budget; same input gives same output | 6 | Q4, Q10, Q13, Q16 | Verified standalone; how risk reduction is measured is a team assumption (Q16) |
| M11-03 | **P0** | Acceptances and policy exceptions stay `PENDING_CISO_APPROVAL` until an authorized Risk Owner/CISO records a signed rationale | 419-2 | `services/approvals`, `domain/seal`; tests `test_treatments.py` | `POST /approvals/{id}/decision`, `POST /policy-exceptions` | No path skips the state; wrong role or empty rationale is refused; decision is audited | 5 | Q2, Q3 | Verified standalone; a typed name under the shared CISO role, not a personal signature (Q3) |
| M12-01 | **P0** | `RTO + WRT <= MTD` is a hard rule; RPO tracked independently; invalid input rejected | 419-2 | `domain/bia`, `services/bia`; tests `test_bia.py` | `POST /bia/assess` | Equal passes; one minute over fails; negative or missing values fail; RPO never enters the sum | 4 | | Verified standalone |
| M12-02 | P1 | Recommend Cold, Warm, Hot, Mirrored or Shared site from MTD and budget; flag vague or unenforceable SLA clauses | 419-2 | `domain/recovery`, `domain/sla`, `services/continuity`, `services/vendors`; tests `test_resilience.py`, `test_resilience_api.py` | `POST /recovery/recommend`, `POST /vendors/{id}/sla` | "No feasible site" is reported; clear and vague sample clauses are told apart | 8 | Q4, Q18, Q20 | Verified standalone |
| M12-03 | P1 | CSIRT role matrix and live countdowns for GDPR (72 h) and Egypt PDPL duties | 419-2 | `domain/breach`, `services/breaches`, `config/breach_rules.json`; tests as M12-02 | `POST /incidents/{id}/breach-clocks` | Fixed test clock before, at and after the deadline | 8 | Q9, Q17, Q19 | Verified standalone |
| M12-04 | P1 | Compare MTTD/MTTC/MTTR with SLAs; draft an after-action review with policy recommendations | 419-2 | `domain/aar`, `domain/report`, `services/aar`, `services/reports`; tests as M12-02 | `POST /incidents/{id}/aar` | Known timestamps give known results; missing ones show "not available" | 8 | Q4 | Verified standalone |

## Cross-cutting constraints

| ID | Constraint | How it will be shown | Stage | Status |
|---|---|---|---|---|
| A-01 | Synthetic data only | Review of `sample_data/`; secret scan | all | In progress |
| A-03 | An LLM never decides maths or approvals | Calculations are plain tested code; works with no LLM | all | In progress: true for everything built so far |
| A-04 | Standalone and Integrated modes | Standalone first; Integrated is required but waits for the team | 9, 10 | In progress: Standalone works for stages 1 to 8; Integrated started: the compliance part is linked in both directions, M01 is not |
| Gate 2 | Builds with docker-compose on mock fixtures | `Dockerfile`; services `grc-risk` and `grc-risk-db` in `docker-compose.yml` | 9 | Verified on GitHub: the images build and all services become healthy (PR 15, 2026-12-25). Also run on the laptop with Docker Desktop, with the compliance part |
| Gate 3 | Chaos tests: timeouts, duplicate events | `scripts/chaos.py`, `tests/test_chaos.py`: duplicates, late and malformed events, timeouts, slow senders, killed server, lost and frozen database | 2, 3, 9 | Verified standalone, without Docker |

## Link to another member's requirement

M09-04 (Member 4) asks for traceability up to the risk item. This part shows the last step: risk, control, clauses, policy and evidence, and gives our real risks to the compliance part, whose trace now ends in them. M09-03 (Member 4) gets our verified findings the same way. Files: `ingestion/compliance`, `services/compliance`; tests `test_compliance_link.py`, `test_dashboard.py`.

## Related stretch and bonus items (not in the baseline)

E03-01 (P2), E04-01 (P2), E05-01 (P2), E06-01 (P3), E07-01 (P3), E08-01 (P3). M10-M12 themselves contain no P2 or P3 feature.

E07-01, risk side only: the page **Timeline** of a risk shows asset, verified finding, containment, residual risk, treatment and After-Action Review in one list (`services/timeline.py`, `test_timeline.py`). The trace across all three parts, with the Red exercise and the Blue alert explanation, is not built, so E07-01 is not claimed as done.
