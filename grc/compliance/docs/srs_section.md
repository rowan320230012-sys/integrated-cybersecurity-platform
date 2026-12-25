# SRS section: M08 and M09 (Member 4 input to the team SRS, Gate 1)

## Actors
CISO / compliance officer: uploads regulations, reviews mappings, records conflict decisions.

## Requirements, design and acceptance check
| ID | Design | Accepted when | Automated test |
|---|---|---|---|
| M08-01 | 47 selected clauses with citation and verification status, SQLite + FTS5 | all required frameworks present and searchable | test_core_has_every_required_framework_with_citations |
| M08-02 | pypdf, split at headings, obligation words, facet patterns | unseen PDF gives cited obligations, mappings and gaps | test_unseen_pdf_gives_cited_obligations |
| M08-03 | POL -> STD -> SOP generated per topic from facets | each level names its parent; each requirement has citations | test_three_tiers_are_linked |
| M08-04 | register of models with four controls and an owner | missing items are flagged | test_ai_register_flags_missing_controls |
| M09-01 | facet-set comparison, many-to-many | four relationship types | test_relationship_rules |
| M09-02 | written reason plus a quote from both clauses; human approval | no mapping without reason and evidence | test_mapping_is_many_to_many_and_explained |
| M09-03 | gaps from control state; drift from verified findings by CWE | an exploit marks the covering control drifted | test_drift_from_verified_findings |
| M09-04 | clause -> control -> policy/SOP -> evidence -> risk item | chain shown as a graph and exported; ends in the risks of the risk part once received | test_trace_reaches_from_clause_to_risk_item, test_samples_are_used_until_the_risk_file_arrives |
| E03-01 | retention duty against erasure duty, human decision | both citations shown together | test_conflicts_show_both_citations |

## Non-functional
Works offline. Listens on 127.0.0.1 only. Uploads limited to 10 MB and 500 pages. No real personal data.

## Open questions, as resolved by this design
- **OQ-01:** local model only (Ollama), optional; documents do not leave the machine. Retrieval is limited to 5 clauses of 1500 characters each.
- **OQ-04:** the two clauses side by side with their quotes; the reviewer records name, decision and reason.
- **DEP-01:** input uses M01's `Finding` and `Incident` models unchanged. Output `compliance-export/0.1` and input `risk-export/0.1` are proposed, not agreed.

## Assumptions (to confirm)
The company processes data of people in the EU (otherwise GDPR would not apply). Control states are mock data.

## Business canvas input
Problem: compliance spreadsheets go stale once a vulnerability is exploited. Value: a verified finding shows which
clauses and controls it affects. Running cost: no API fees with a local model; hardware and staff review time remain.
