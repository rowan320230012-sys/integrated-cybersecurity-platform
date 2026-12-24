# Requirement Traceability Matrix: M10, M11, M12

Source: course SRS v2.0. The wording below is a summary; the SRS decides.
Baseline of the shared code: `main` at `f7d7e9d`.

Status values: `Not started`, `In progress`, `Implemented`, `Verified` (tests ran and passed).
Endpoints and modules below are **planned**. The foundation exists (risk register, audit log), but it completes no requirement by itself. Built so far for M10-01: `GET /methodologies`, `POST /risks/{id}/recalculate`, `GET /risks/{id}/history`. Built for M10-03: `POST /webhooks/finding`, `GET /findings`, `POST /risks/{id}/findings`; tests in `tests/test_findings_api.py`. Screens for both are in `app/web/`; tests in `tests/test_pages.py`. Open items (Q) are in `OPEN_QUESTIONS.md`.

## Mandatory features (4 x P0, 7 x P1)

| ID | Pri | Requirement | Rubric | Planned module | Planned endpoint | Acceptance check | Stage | Open | Status |
|---|---|---|---|---|---|---|---|---|---|
| M10-01 | P1 | Selectable scoring: OCTAVE Allegro, CRAMM, MEHARI, EBIOS, ISO 27005 / NIST SP 800-30, with visible weights | 419-1 | `domain/methodologies` | `GET /methodologies`, `POST /risks/{id}/recalculate` | Each method matches values taken from its cited source; weights visible | 1, 7 | Q7 | In progress: NIST SP 800-30 done; OCTAVE Allegro, CRAMM, MEHARI and EBIOS not started |
| M10-02 | P1 | AI-assisted SPOF detection on the asset graph and STRIDE classification | 419-1 | `threat_model` | `GET /threat-models`, `GET /threat-models/spof` | Known graph gives the known SPOFs; all six STRIDE classes handled | 7 | Q5 | Not started |
| M10-03 | **P0** | A verified Red finding raises likelihood/exploitability and recalculates inherent risk | 419-3 | `ingestion`, `domain/risk_engine` | `POST /webhooks/finding` | Risk rises; a repeat has no second effect; an unverified finding is refused | 2 | Q2, Q8a | Verified standalone with the sample finding; delivery from the live M01 server not tested |
| M10-04 | **P0** | A Blue containment or patch outcome recalculates residual risk and shows before/after | 419-3 | `ingestion`, `domain/risk_engine` | `POST /webhooks/incident` | Only an executed containment lowers residual risk; updates to a known incident are applied; before/after shown | 3 | Q2, Q8b, Q9 | Not started |
| M11-01 | P1 | Mitigate, Transfer, Avoid, Accept workflows for every risk register entry | 419-2 | `services/treatments` | `POST /risks/{id}/treatments` | Each strategy has its own required fields and states | 5 | | Not started |
| M11-02 | P1 | Deterministic optimizer selects the highest risk-reduction portfolio within the budget cap | 419-2 | `domain/optimizer` | `POST /treatments/optimize` | Equals brute force on small cases; cost never exceeds budget; same input gives same output | 6 | Q4, Q10 | Not started |
| M11-03 | **P0** | Acceptances and policy exceptions stay `PENDING_CISO_APPROVAL` until an authorized Risk Owner/CISO records a signed rationale | 419-2 | `services/approvals`, `security` | `POST /approvals/{id}/decision` | No path skips the state; wrong role or empty rationale is refused; decision is audited | 5 | Q2, Q3 | Not started |
| M12-01 | **P0** | `RTO + WRT <= MTD` is a hard rule; RPO tracked independently; invalid input rejected | 419-2 | `domain/bia` | `POST /bia/assess` | Equal passes; one minute over fails; negative or missing values fail; RPO never enters the sum | 4 | | Not started |
| M12-02 | P1 | Recommend Cold, Warm, Hot, Mirrored or Shared site from MTD and budget; flag vague or unenforceable SLA clauses | 419-2 | `services/recovery`, `services/sla` | `POST /recovery/recommend`, `POST /vendors/{id}/sla` | "No feasible site" is reported; clear and vague sample clauses are told apart | 8 | Q4 | Not started |
| M12-03 | P1 | CSIRT role matrix and live countdowns for GDPR (72 h) and Egypt PDPL duties | 419-2 | `services/csirt` | `POST /incidents/{id}/breach-clocks` | Fixed test clock before, at and after the deadline | 8 | Q6, Q9 | Not started |
| M12-04 | P1 | Compare MTTD/MTTC/MTTR with SLAs; draft an after-action review with policy recommendations | 419-2 | `services/aar` | `POST /incidents/{id}/aar` | Known timestamps give known results; missing ones show "not available" | 8 | Q4 | Not started |

## Cross-cutting constraints

| ID | Constraint | How it will be shown | Stage | Status |
|---|---|---|---|---|
| A-01 | Synthetic data only | Review of `sample_data/`; secret scan | all | In progress |
| A-03 | An LLM never decides maths or approvals | Calculations are plain tested code; works with no LLM | all | Not started |
| A-04 | Standalone and Integrated modes | Standalone first; Integrated is required but waits for the team | 9, 10 | Not started |
| Gate 2 | Builds with docker-compose on mock fixtures | Own service in `docker-compose.yml` | 9 | Not started |
| Gate 3 | Chaos tests: timeouts, duplicate events | Tests for duplicate, late and malformed events | 2, 3, 9 | Not started |

## Related stretch and bonus items (not in the baseline)

E03-01 (P2), E04-01 (P2), E05-01 (P2), E06-01 (P3), E07-01 (P3), E08-01 (P3). M10-M12 themselves contain no P2 or P3 feature.
