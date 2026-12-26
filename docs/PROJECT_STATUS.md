# Project status, 2026-12-26

Based on `main` at `ef04d62` plus the Blue work, which is not committed yet. The SRS decides if the wording here differs.
Everything was run in a Linux test machine with synthetic data. **No real Windows, network device, Active Directory or
virtual machine was available, and nothing was checked on the team's own computers.**

**D** done and verified. **R** implemented, needs review. **P** partly implemented. **M** missing.
**B** blocked by missing access. **C** needs confirmation by the team or the instructor. All tests named here were run and passed.

## 1. Every requirement

### M01 Shared infrastructure
| ID | Asks for | Status | Where, and how it was checked | Open |
|---|---|---|---|---|
| M01-01 P0 | Invented company: assets, tiers, owners, no real data | D | `fixtures/`, `shared/services/asset_registry.py`; `tests/` | GRC's own servers are not in the asset list |
| M01-02 P0 | API-01 asset profile below 500 ms | D | `shared/routers/assets.py`; p95 2.3 ms in `scripts/chaos.py` | |
| M01-03 P0 | Run ID and stage on Red traffic and Blue logs, never an ML feature | P | `shared/tagging.py`, `blue/sanitize.py`; removal tested | No Red traffic exists to tag |
| M01-04 P0 | API-03 findings, JSON and SARIF, unverified refused | D | `shared/routers/findings.py`; tests, end-to-end step 1 | |
| M01-05 P0 | API-04 incidents with explanation, times, containment | D | `shared/routers/incidents.py`, now used by Blue; steps 3 to 8 | No field for the patch result or the related finding |
| M01-06 P1 | Views per role, audit log | D | `shared/web`, `shared/services/auth.py`; tests | One shared key per role, no personal login |

### M02 to M04 Red (CNC 418)
| ID | Asks for | Status |
|---|---|---|
| M02-01 P0 | Rank targets by tier and regulation | M |
| M02-02 P1 | Web and session weaknesses | M |
| M02-03 P1 | Business logic and access control | M |
| M02-04 P1 | Chatbot and LLM endpoints | M |
| M02-05 P1 | Mobile backend and API | M |
| M03-01 P0 | Session and memory store | M |
| M03-02 P1 | Response inspection | M |
| M03-03 P1 | Chain of at least two weaknesses | M |
| M03-04 P0 | Step limits and throttling | M |
| M04-01 P0 | Hard-coded target allowlist | M |
| M04-02 P0 | Verification by browser and callback | M |
| M04-03 P0 | Unproven findings are dropped | M |
| M04-04 P1 | Chained JSON and SARIF export | M |

`red/` is empty in `main` and in every branch we could see. If the Red member has work elsewhere, it must be added. The other parts use
`fixtures/finding_sample.json` in its place. This work did not build an attack engine.

### M05 Collection (CNC 411)
| ID | Asks for | Status | Where, and how it was checked | Open |
|---|---|---|---|---|
| M05-01 P0 | Two perimeter sources | D | Suricata and UFW/iptables, `blue/collectors/network.py`; `test_collectors.py` | Synthetic logs only |
| M05-02 P0 | Windows and AD events without slowing the host | R, B | `blue/windows_collector/`; its tests | `--live` and the load on the host were never tested on real Windows |
| M05-03 P0 | auth.log, syslog, auditd | D | `blue/collectors/`; `test_collectors.py` | Synthetic logs only |
| M05-04 P0 | One schema | D | `blue/schema.py`, `blue/windows_adapter.py`; tests | Windows events reach the full schema through the adapter |

### M06 Detection (CNC 411)
| ID | Asks for | Status | Where, and how it was checked | Open |
|---|---|---|---|---|
| M06-01 P1 | Rules for T1558.003, T1110.003, T1557.002 | D | `blue/detection/`; `test_detection.py` | Shared gateways can look like spraying |
| M06-02 P1 | Model on logins, DNS, lateral movement; balanced data | R, C | `blue/anomaly/`; `test_features.py`, `test_model.py` | 601 benign and 289 malicious rows, balanced by class weights. Is that enough for "balanced"? |
| M06-03 P0 | Explanation on every detection **and** recommendation | D | `blue/anomaly/explain.py`, `blue/triage/analyze.py`, `Request.features`; `test_triage.py`: contributions add up to the score | Exact tree-path contributions, not the SHAP library |
| M06-04 P1 | Brief from ATT&CK and asset criticality, LLM/RAG | R | `blue/triage/brief.py`, `knowledge.py`; `test_triage.py` | Never run with a real local model; seven techniques |
| M06-05 P0 | Confusion matrix on a labelled mixed-OS set, threshold trade-off | D | `blue/evaluation/`, [results](../blue/evaluation/RESULTS.md); `test_evaluation.py` | Synthetic, same story generators as training, so optimistic |

### M07 Response (CNC 411)
| ID | Asks for | Status | Where, and how it was checked | Open |
|---|---|---|---|---|
| M07-01 P1 | Intent apart from vendor drivers | R, B | `blue/response/drivers.py`; iptables really blocked an address inside a container; `test_response.py` | FortiGate, Cisco, AD and Windows Firewall only show their commands |
| M07-02 P0 | Automatic for tier 3/4 above a threshold, person for tier 1/2 | D, C | `blue/response/gate.py`; `test_response.py` | The SRS gives no threshold. 0.90 is ours |
| M07-03 P0 | Protected servers are never touched | D | `blue/response/guard.py`; by name, address and after approval; `test_response.py` | GRC addresses must be set in `BLUE_PROTECTED_IPS` |
| M07-04 P1 | Retest Red proofs against filter rules, export MTTD, MTTC, MTTR | P | `blue/response/virtual_patch.py`; end-to-end steps 6 to 9 | Works for the sample SQL injection finding in our lab shop. Real Red proofs are missing |

### M08 to M12 GRC (CNC 419)
Not changed by this work. Their existing tests were run again. The authors' own limits are in the README of each part.

| ID | Asks for | Status | Where | Open |
|---|---|---|---|---|
| M08-01 P0 | Core standards | D, C | `grc/compliance/data`, `store.py` | Selected clauses. PCI DSS and ISO text not checked against licensed copies |
| M08-02 P1 | Upload an unseen regulation | D | `ingest.py` | Word patterns; very limited Arabic; no scanned PDFs |
| M08-03 P1 | Policies in three tiers | D | `analysis.py` | |
| M08-04 P1 | AI model register | R | `registry.py` | Must list the real Blue model and the optional local model |
| M09-01 P1 | Mapping between frameworks | D | `mapping.py`, `facets.py` | |
| M09-02 P0 | Written reasons for mappings | D | `mapping.py` | |
| M09-03 P1 | Gaps and drift | D | `analysis.py` | |
| M09-04 P1 | Clause to risk trace | D | `analysis.py` | |
| M10-01 P1 | Selectable methods | D, C | `grc/risk/app/domain/methodologies` | CRAMM table comes from a paper (Q7) |
| M10-02 P1 | SPOF and STRIDE | D, C | `domain/threat_model` | "AI-assisted" is built with fixed rules (Q5) |
| M10-03 P0 | Finding raises inherent risk | D, C | `services/findings`; end-to-end step 2 | The size of the change is a team assumption (Q8a) |
| M10-04 P0 | Containment lowers residual risk | D, C | `services/incidents`; end-to-end step 9 | Team assumption (Q8b) |
| M11-01 P1 | Four treatments | D | `services/treatments` | |
| M11-02 P1 | Budget optimizer | D, C | `domain/optimizer` | Meaning of ROI (Q10) |
| M11-03 P0 | CISO sign-off | D, C | `services/approvals` | What counts as signed (Q3) |
| M12-01 P0 | `RTO + WRT <= MTD` | D | `domain/bia` | |
| M12-02 P1 | Recovery site, SLA audit | D, C | `domain/recovery`, `domain/sla` | Own word lists (Q18) |
| M12-03 P1 | CSIRT and breach clocks | D, C | `domain/breach` | Which laws apply (Q17) |
| M12-04 P1 | After-action review | D, C | `domain/aar` | Targets are samples (Q4) |

### Stretch and bonus
| ID | Status | State |
|---|---|---|
| E01-01 WAF evasion (Red) | M | |
| E02-01 concept drift (Blue) | P | One detector alone never blocks automatically, so an uncertain case waits for a person. There is no drift detector |
| E03-01 legal conflicts (GRC) | D | `analysis.conflicts` |
| E04-01 roles and tamper-evident log | P | Roles work. M01's log is not tamper-evident; there is no single sign-on |
| E05-01 AI cost metering | M | |
| E06-01 AI quality gates and fallback | P | Blue briefs fall back to a template and drop invented facts. No measured release thresholds |
| E07-01 one trace view | P | GRC shows a timeline per risk, M01 one per run. No view across all parts |
| E08-01 chaos and evasion round | P | Duplicates, late events, bad JSON and outages pass. The live Red against Blue round needs Red |

### Constraints, open design questions, deliverables
| Item | Status | State |
|---|---|---|
| A-01 synthetic data | D | Blue events carry `synthetic`; nothing goes to an outside AI |
| A-02 isolated lab | P | Containment only in a container, the lab shop only on 127.0.0.1. There are no lab virtual machines |
| A-03 AI has no authority | D | The model output cannot reach `gate.py` |
| A-04 alone and integrated | D, without Red | `docker-compose.integrated.yml`, 11 of 11 steps |
| DEP-01 schema freeze | C | `shared/models/` works for all; the team has not formally frozen it |
| DEP-02 run ID is no feature | D | `test_run_id_is_only_attached_after_detection`, `test_sanitize.py` |
| OQ-01 where the AI runs | D, C | Local only, in Blue and in compliance |
| OQ-02 Red memory limits | M | Belongs to Red |
| OQ-03 which drivers | D, C | iptables, Windows Firewall, AD, FortiGate, Cisco |
| OQ-04 two laws conflict | D | Compliance page **Conflicts** |
| Report of 8 to 10 pages, 3 to 5 minute video, business canvas | M | Drafts of sections exist in `docs/` and in the GRC folders |

## 2. Problems, most urgent first
| Level | Problem | Next step |
|---|---|---|
| Critical | No Red engine: 13 requirements missing, 6 of them P0 | Red member |
| High | No test on real Windows, AD, FortiGate or lab machines | Access to the lab |
| High | All detection numbers are synthetic | Record labelled lab logs, then run the same evaluation |
| High | The joint report, video and canvas do not exist | Whole team |
| Medium | A shared gateway looks like spraying: 13 of 20 benign cases at the default of 3 users, 4 benign cases at 5 | Choose `spray_min_users` with lab data |
| Medium | Normal CDN lookups are flagged by the model in 7 of 20 cases | Lab DNS data |
| Medium | The model misses kinds of attack it was not trained on | Say it; the rules cover part of it |
| Medium | Score 0.90, evidence effects and other values are team assumptions | Section 5 |
| Low | One lab driver runs for real, and its rules end with the container | Enough for the demo |

Fixed in this work: M01 could not reach GRC in Docker (separate networks); no webhook key was created; GitHub did not run the
Blue tests; a rule alone could have blocked a harmless gateway; a dry run would have lowered the residual risk.

## 3. Test results
| What | Command | Result |
|---|---|---|
| Shared API | `python -m pytest -q` | 20 passed |
| Blue | `python -m pytest -q blue` | 387 passed |
| Compliance | `python -m pytest -q grc/compliance/tests` | 129 passed |
| GRC risk | `python -m pytest -q grc/risk/tests` | 1039 passed, 2 skipped (the two SQLite cases of a PostgreSQL-only test) |
| Risk screens | `npm test`, `npm run build` | 13 passed, build finished |
| All parts, no Docker | `python scripts/e2e_platform.py` | 11 of 11 PASS |
| All parts, Docker and PostgreSQL | same, with both compose files | 11 of 11 PASS |
| Shared API exchange and chaos | `scripts/smoke_gate2.py`, `scripts/chaos.py` | all PASS |
| GRC risk chaos | `python -m grc.risk.scripts.chaos` | all PASS |
| GRC switched off while a finding arrives | by hand | delivered after the restart |
| Real block in the lab container | `blue.soc run ... --live` | rule added there, none on the host |

The Docker images were built behind a company-style proxy, so the base image got its certificate and a ready `iptables` program. The
`apt-get install iptables` line of `blue/Dockerfile` itself was **not** run and must be tried once on a normal connection.
The GRC risk tests were run in four groups against a normal PostgreSQL 16 on a network port: no failure, no error. With the small
PostgreSQL that the tests start themselves, that server stopped during some runs on this machine, and pytest then reported
"connection refused" errors. Nothing in the project was changed for this.

## 4. Changed files
New: `blue/` as a whole (in this work: `triage/`, `response/`, `evaluation/`, `anomaly/explain.py`, `soc.py`, `Dockerfile`,
`samples/spray_burst.log`, three test files), `docker-compose.integrated.yml`, `scripts/e2e_platform.py`, `docs/DEMO.md`,
this file.
Changed outside Blue: `docker-compose.yml` (service `blue`), `scripts/make_env.py` (`GRC_WEBHOOK_KEY`), `.github/workflows/ci.yml` (Blue
tests), `.gitignore`, `.dockerignore`, `README.md`, `docs/integration_guide.md`. The owners of M01 should look at these.
`shared/`, `fixtures/` and `grc/` were not changed.

## 5. Needs a decision
1. Automatic blocking from a score of 0.90, and only `block_ip`. (Team)
2. Are class weights enough for a "balanced" dataset in M06-02? (Instructor)
3. Do exact tree contributions count for "e.g., SHAP values" in M06-03? (Instructor)
4. MTTR: we count from detection to resolution. (Team)
5. Freeze of the shared formats, and a field for the patch result. (Members 1, 3, 5)
6. Who delivers Red, and when? (Team)
7. The open questions of GRC: [OPEN_QUESTIONS.md](../grc/risk/docs/OPEN_QUESTIONS.md).
