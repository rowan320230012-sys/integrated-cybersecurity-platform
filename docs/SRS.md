# Software Requirements Specification: Integrated Red-Blue-GRC Cybersecurity Platform

| | |
|---|---|
| **Course** | CNC 418 (Software Security), CNC 411 (Fundamentals of Cybersecurity), CNC 419 (IT Security and Risk Management) |
| **Instructor** | Dr. Muhammad Hataba, Fall 2026 |
| **Baseline** | Course SRS v2.0 (Enterprise Edition). This document follows it and does not replace it. |
| **Version** | 0.1 DRAFT, 2026-12-26 |
| **Drafted by** | Member 1 (shared infrastructure and integration) |
| **Status** | Draft for team review. Items marked **TEAM TO CONFIRM** need a decision or an owner's text. |

> **How to read this draft.** Section 6.1 (M01) is written in full from the working code and tests. Modules M02 to M12 list the course features with their owners and point to each owner's own documents. Where an owner has not yet written a design, the table says so instead of guessing. Gate 1 of the course asks for a complete SRS in Week 4; if that date has passed, this is the catch-up version.

## 1. Introduction
### 1.1 Purpose
This document states what the platform must do, the rules it works under, and how each requirement is checked. It is written for the five team members, the instructor, and anyone who must run or grade the system.

### 1.2 Scope
One integrated platform, built by five members, in three courses:
- **Red Team (CNC 418):** finds weaknesses in a synthetic company and proves each one.
- **Blue Team (CNC 411):** detects attacks, explains each alert, and contains the attack safely.
- **GRC (CNC 419):** turns findings and incidents into risk, compliance status, recovery plans and decisions.
- **Shared infrastructure (M01):** the invented company, the four shared APIs, roles and the audit log.

Each part must work **alone** (Standalone Mode) and **together** (Integrated Mode), SRS assumption A-04. The team decided to finish and defend each part alone first, and to add integration afterwards.

### 1.3 Definitions
| Term | Meaning |
|---|---|
| MTD, RTO, WRT, RPO | Longest tolerable outage; target time to restore; time to verify the restored service; tolerable data loss. Rule: RTO + WRT must not exceed MTD |
| MTTD, MTTC, MTTR | Mean time to detect, contain and recover from an incident |
| SARIF 2.1.0 | A standard file format for security findings |
| XAI | Explainable AI: a reason a person can read for each alert |
| STRIDE, SPOF | A threat classification; a single point of failure |
| SOAR | Automated response to incidents |
| BIA, AAR | Business impact analysis; after-action review |
| ADR | Architecture decision record |

### 1.4 References
Course SRS v2.0; `docs/conventions.md` (shared field names); `docs/openapi.json` (API contract); `docs/scenario.md`; `docs/RTM.md` (M01 requirements to code and tests); `docs/TEST_REPORT.md`.

## 2. Overall description
### 2.1 Product vision
One system where Red proves a weakness, Blue stops the matching attack and explains why, and GRC updates risk, compliance and budget from both, on one synthetic company.

### 2.2 The scenario
An invented **online payments company**: a customer web portal, a payments API, a mobile backend, an AI support chatbot, a Windows domain, Linux servers, a database, a firewall and a SIEM. It has 12 assets in four criticality tiers and 8 invented accounts. The standards in scope are PCI-DSS, GDPR, Egypt's Personal Data Protection Law (PDPL), ISO 27001 and ISO 42001. The company name is deliberately not a real one. See `docs/scenario.md`.

### 2.3 Actors
| Actor | Course | Does |
|---|---|---|
| Red Team operator | 418 | Sets the authorized scope, runs campaigns, reviews proof, publishes findings |
| SOC analyst | 411 | Watches telemetry, investigates explained alerts, approves high-impact containment |
| CISO / risk owner / compliance officer | 419 | Loads regulations, chooses risk methods, runs the optimizer, signs risk acceptances and reviews |
| Platform administrator / AI governance officer | Shared | Manages assets, roles, budgets and audit trails |

### 2.4 Architecture
Five logical layers (course SRS section 1.2) and where our parts sit:

| Layer | Components | Modules |
|---|---|---|
| 1. User experience | Red console, SOC workbench, CISO portal, admin dashboard | M01 (Workspace), M05, M09, M12 |
| 2. Business services | Attack planner, detection and triage, SOAR, compliance engine, risk and budget optimizer, BIA and AAR | M02, M03, M06, M07, M09, M10, M11 |
| 3. Identity, safety and governance | Target allowlist, self-DoS gate, CISO sign-off, AI governance | M01, M04, M08, M12 |
| 4. Intelligence and assets | Payload model, verifier, anomaly detector and SHAP, regulation retrieval, calculators | M02, M03, M04, M06, M09, M10, M11 |
| 5. Integration and persistence | API gateway (API-01 to 04), normalizer, SARIF exporter, shared data model | M01, M05, M09, M12 |

Integrated flow: Red reads **API-01** (assets), posts **API-03** (verified findings); Blue posts **API-04** (incidents); GRC reads all three and recalculates risk. A diagram is in `docs/architecture.md`.

### 2.5 Operating environment
Python 3.14, FastAPI, PostgreSQL 16 (SQLite for local runs), React for the GRC risk screens, Docker Compose. Runs on one laptop. All traffic stays on the laptop or in Docker networks.

## 3. Assumptions and constraints
| ID | Statement | How we meet it |
|---|---|---|
| A-01 | All data is synthetic. No real personal data goes to an external AI service | Every asset, account, vendor and incident is invented; accounts have no passwords; screens show "Synthetic demo data" |
| A-02 | All attack and containment traffic stays inside isolated lab networks | Docker bridge networks; Red allowlist (M04-01). **TEAM TO CONFIRM:** asset addresses are 10.10.x.x but the Red allowlist allows only localhost and Docker lab ranges |
| A-03 | AI is a planner and explainer, never the only authority for a vulnerability, a risk calculation or a high-impact approval | Verification by code (M04-02), calculators in code (M11-02, M12-01), human gates (M07-02, M11-03) |
| A-04 | Each part works standalone with mock files and integrated over HTTP | Shared formats and `fixtures/`; integration through `shared/` added after |
| Project 1 | The scenario is an invented online payments company | Team decision, 2026-12-18 |
| Project 2 | Standalone first, integration last | Team decision, `docs/conventions.md` item 9 |
| Project 3 | Access is by API key per role, not by named user | Simple and testable; see Known limits |
| Constraint | The repository is public. No keys, `.env`, course PDF or licensed standard texts may be committed | Secret scan in CI; `.gitignore`; each key kept in `.env` |

## 4. Dependencies and open design questions (course SRS 4.2)
| ID | Question | Owner | Answer or status |
|---|---|---|---|
| DEP-01 Schema freeze | Which JSON Schema / OpenAPI contract and UTC format freeze in Week 4? | M01, all | **Proposed:** schemas come from the code (`shared/models/`), OpenAPI at `docs/openapi.json`, UUID v4 ids, time `YYYY-MM-DDTHH:MM:SSZ`, `snake_case` names (`docs/conventions.md`). **TEAM TO CONFIRM:** the other owners have not approved it; our file is OpenAPI 3.1 and the SRS says 3.0 (ask the instructor) |
| DEP-02 No-cheating rule | How do we prove `X-Exercise-Run-ID` is stripped before ML? | M01, Member 3 | `shared/tagging.py`: `extract_tags()` for scoring, `strip_tags()` before features. Proven for the helper by tests. **Open:** Blue must call it and show the line in its code (ADR 0004) |
| OQ-01 LLM hosting split | Which tasks use a local model and which an external one? | Members 2, 3, 4 | **TEAM TO DECIDE.** Compliance part supports an optional local model (Ollama). Rule from A-01: nothing personal leaves the machine |
| OQ-02 State and loop control | How does the Red agent keep context short and avoid loops in a 5-step chain? | Member 2 | **OWNER TO ANSWER** (M03-01, M03-04) |
| OQ-03 Vendor SOAR abstraction | Which firewall and OS drivers does the SOAR adapter implement? | Member 3 | **OWNER TO ANSWER** (M07-01) |
| OQ-04 Conflict adjudication | How does the UI show two conflicting regulations to a reviewer? | Member 4 | **OWNER TO ANSWER** (M09-02, E03-01). The compliance part already flags retention and erasure conflicts |

More open items: `docs/OPEN_QUESTIONS.md`.

## 5. Shared interfaces (M01-02 to M01-05)
### 5.1 Common rules
- Every `/api/v1` call needs the header `X-API-Key`. 401 without or with a wrong key, 403 for a role that may not do the call, 429 if the role used its hourly budget (when one is set).
- Every error has one shape: `{"error": {"code", "message", "details"}, "request_id"}`. Every answer carries `X-Request-ID`.
- Unknown fields and malformed input are refused with **HTTP 422**. Times must be UTC.
- The same item sent twice is accepted once: identical repeat gives 200 and no new record; same id with other content gives 409.
- Items that arrive late are stored and listed by the time of the event, not the time of arrival.

### 5.2 The four APIs
| API | Call | Who | Purpose |
|---|---|---|---|
| API-01 | `GET /api/v1/assets/profile` (also `/details`, `/identities`, `/{asset_id}`) | all roles | Asset criticality: id, hostname, address, tier, MTD, RPO, standards. Under 500 ms |
| API-02 | `POST /api/v1/exercises`, `GET /api/v1/exercises`, `GET` and `PATCH /api/v1/exercises/{run_id}`, `GET .../timeline` | Red, admin write; all read | Exercise runs and the story of one run |
| API-03 | `POST /api/v1/findings`, `GET /api/v1/findings` | Red, admin post | Verified findings in JSON or SARIF 2.1.0; unverified ones refused |
| API-04 | `POST /api/v1/incidents`, `PATCH /api/v1/incidents/{id}`, `GET /api/v1/incidents` | Blue, admin write | Incidents with the AI explanation, times and containment |
| Admin | `GET /api/v1/admin/audit`, `/audit/verify`, `/usage` | CISO and admin; usage admin only | Audit log, the log check, usage numbers |

### 5.3 Incident optional fields (asked for by the GRC part)
Besides the required fields, an incident may carry: `related_finding_ids`, `patch_status` (`verified` or `failed`), `patch_verified_at`, `personal_data_affected`, `updated_at`. Senders that do not know them leave them out. The server stamps `updated_at` on every update, so a reader can ignore an older delivery. **TEAM TO CONFIRM** with Members 3 and 5 before the schema freeze.

## 6. Functional requirements by module
The feature IDs, names and priorities are those of the course SRS v2.0. Priorities: P0 foundation, P1 core, P2 advanced, P3 bonus.

### 6.1 M01: Shared infrastructure (owner: Member 1)
**Status: M01-01 to M01-06 done and tested.** Proof: `docs/RTM.md`, `docs/TEST_REPORT.md`.

| ID | Requirement | Priority | Design | Verified by |
|---|---|---|---|---|
| M01-01 | A coherent synthetic company: assets, owners, tiers 1 to 4, no real personal data | P0 | 12 assets and 8 accounts in `fixtures/`; the rule RTO + WRT <= MTD is checked when they load | `test_team_contract.py` |
| M01-02 | Asset criticality API in under 500 ms | P0 | The registry is read once and kept in memory | `test_assets.py`, `scripts/chaos.py` (p95 about 3 ms) |
| M01-03 | Exercise tags `X-Exercise-Run-ID` and `X-Attack-Stage` | P0 | `tag_headers`, `extract_tags`, `strip_tags` in `shared/tagging.py` | `test_exercises.py` |
| M01-04 | Verified findings in JSON and SARIF; refuse unverified | P0 | `shared/routers/findings.py`, `shared/services/sarif.py` | `test_findings_incidents.py` |
| M01-05 | Incidents with explanation, MTTD, MTTC, MTTR and containment | P0 | `shared/routers/incidents.py`; times computed from timestamps win over typed numbers | `test_findings_incidents.py`, `test_incident_patch_fields.py` |
| M01-06 | Separate views for Red, SOC, CISO, Admin with audited actions | P1 | Four keys and roles; Workspace page with a view for each role; every write adds an audit row | `test_exercises.py`, `test_audit_chain.py` |

Bonus items M01 contributes to:

| ID | What M01 provides | Status |
|---|---|---|
| E04-01 RBAC and tamper-evident log | Roles, and an audit log in which each row is sealed with the row before it (HMAC with a secret key); a check finds a changed or removed row | Roles and tamper-evident log done. **No single sign-on** |
| E05-01 Metering | Calls, errors, response time and a synthetic cost for each part of the API, on the admin page; optional hourly call budget per role | Done for API calls. M01 uses no AI model, so there are no token counts |
| E07-01 Traceability view | Workspace "Traceability": asset, exercise, finding, Blue alert, containment, patch, in time order | Done for M01's data. Residual risk and after-action report come from GRC when integrated |
| E08-01 Chaos resilience | Duplicates, late events, malformed JSON, GRC outage with retry, 100 simultaneous writes | Done for M01's side |


### M02: Red: autonomous attack engine (owner: Member 2)
**Not in the repository yet.** The `red/` folder is empty on `main` (checked 2026-12-26). Member 2 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M02-01 | GRC-Driven Target Prioritization | P0 | TO BE WRITTEN BY OWNER |
| M02-02 | Web & Session Security Exploitation | P1 | TO BE WRITTEN BY OWNER |
| M02-03 | Business Logic & Access Control Probing | P1 | TO BE WRITTEN BY OWNER |
| M02-04 | LLM & ML Endpoint Red Teaming | P1 | TO BE WRITTEN BY OWNER |
| M02-05 | Mobile Backend & API Traffic Analyzer | P1 | TO BE WRITTEN BY OWNER |

### M03: Red: agent memory, reflection and attack chains (owner: Member 2)
**Not in the repository yet.** The `red/` folder is empty on `main` (checked 2026-12-26). Member 2 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M03-01 | Persistent Session & Memory Store | P0 | TO BE WRITTEN BY OWNER |
| M03-02 | Reflection & Parser Context Inspector | P1 | TO BE WRITTEN BY OWNER |
| M03-03 | Multi-Step Attack Chain Planner (mandatory) | P1 | TO BE WRITTEN BY OWNER |
| M03-04 | Loop Prevention & Rate Governor | P0 | TO BE WRITTEN BY OWNER |

### M04: Red: safety and verification (owner: Member 2)
**Not in the repository yet.** The `red/` folder is empty on `main` (checked 2026-12-26). Member 2 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M04-01 | Hard-Coded Target Allowlist Guardrail | P0 | TO BE WRITTEN BY OWNER |
| M04-02 | Headless Browser & OOB Callback Verifier | P0 | TO BE WRITTEN BY OWNER |
| M04-03 | Anti-Hallucination Gate | P0 | TO BE WRITTEN BY OWNER |
| M04-04 | Chained JSON & SARIF 2.1.0 Exporter | P1 | TO BE WRITTEN BY OWNER |

### M05: Blue: telemetry collection and normalization (owner: Member 3)
**Not in the repository yet.** The `blue/` folder is empty on `main` (checked 2026-12-26). Member 3 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M05-01 | Multi-Vendor Perimeter Log Collector | P0 | TO BE WRITTEN BY OWNER |
| M05-02 | Windows & Active Directory Artifact Collector | P0 | TO BE WRITTEN BY OWNER |
| M05-03 | Linux Host & Auditd Collector | P0 | TO BE WRITTEN BY OWNER |
| M05-04 | Unified Schema Normalizer (ECS/OCSF-aligned) | P0 | TO BE WRITTEN BY OWNER |

### M06: Blue: detection and explainable AI (owner: Member 3)
**Not in the repository yet.** The `blue/` folder is empty on `main` (checked 2026-12-26). Member 3 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M06-01 | Deterministic Correlation Rule Engine | P1 | TO BE WRITTEN BY OWNER |
| M06-02 | Behavioral ML Anomaly Detector | P1 | TO BE WRITTEN BY OWNER |
| M06-03 | Mandatory Explainable AI (XAI) Rationale Engine | P0 | TO BE WRITTEN BY OWNER |
| M06-04 | LLM/RAG Alert Triage & MITRE Mapping | P1 | TO BE WRITTEN BY OWNER |
| M06-05 | Labeled Confusion Matrix & Sensitivity Trade-off Suite | P0 | TO BE WRITTEN BY OWNER |

### M07: Blue: response (SOAR) (owner: Member 3)
**Not in the repository yet.** The `blue/` folder is empty on `main` (checked 2026-12-26). Member 3 writes the design and links it here.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M07-01 | Vendor-Neutral Action Abstraction Layer | P1 | TO BE WRITTEN BY OWNER |
| M07-02 | Tiered Autonomy & Human-in-the-Loop Gate | P0 | TO BE WRITTEN BY OWNER |
| M07-03 | Self-DoS & Allowlist Safety Guardrails | P0 | TO BE WRITTEN BY OWNER |
| M07-04 | Virtual Patch Validation & KPI Telemetry Export | P1 | TO BE WRITTEN BY OWNER |

### M08: GRC Compliance: regulations and policies (owner: Member 4)
**In the repository:** `grc/compliance/`. Design text: `grc/compliance/docs/srs_section.md`. Per-feature status: the owner's own documents.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M08-01 | Pre-Loaded Core Regulatory Knowledge Base | P0 | owner's documents |
| M08-02 | Dynamic Unseen Regulation PDF Ingestion | P1 | owner's documents |
| M08-03 | Multi-Tier Policy Hierarchy Generator | P1 | owner's documents |
| M08-04 | AI Model Governance Registry (ISO 42001 and PDPL) | P1 | owner's documents |

### M09: GRC Compliance: mapping and traceability (owner: Member 4)
**In the repository:** `grc/compliance/`. Design text: `grc/compliance/docs/srs_section.md`. Per-feature status: the owner's own documents.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M09-01 | Many-to-Many Control Equivalence & Overlap Mapper | P1 | owner's documents |
| M09-02 | Explainable Mapping Rationale Generator | P0 | owner's documents |
| M09-03 | Compliance Gap & Drift Analyzer | P1 | owner's documents |
| M09-04 | End-to-End Traceability Graph | P1 | owner's documents |

### M10: GRC Risk: risk assessment (owner: Member 5)
**In the repository:** `grc/risk/`. Design and status per feature: `grc/risk/docs/RTM.md`, `IMPLEMENTATION_CHECKLIST.md`, decisions in `grc/risk/docs/adr/`.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M10-01 | Selectable ISRM Methodology Engine | P1 | `grc/risk/docs/RTM.md` |
| M10-02 | AI-Assisted Dependency, SPOF & STRIDE Modeler | P1 | `grc/risk/docs/RTM.md` |
| M10-03 | Live Inherent Risk Elevation (Red webhook) | P0 | `grc/risk/docs/RTM.md` |
| M10-04 | Live Residual Risk Recalculation (Blue webhook) | P0 | `grc/risk/docs/RTM.md` |

### M11: GRC Risk: treatment and approval (owner: Member 5)
**In the repository:** `grc/risk/`. Design and status per feature: `grc/risk/docs/RTM.md`, `IMPLEMENTATION_CHECKLIST.md`, decisions in `grc/risk/docs/adr/`.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M11-01 | Four-Strategy Risk Treatment Workbench | P1 | `grc/risk/docs/RTM.md` |
| M11-02 | Algorithmic Budget-Constrained ROI Optimizer | P1 | `grc/risk/docs/RTM.md` |
| M11-03 | Mandatory Human-in-the-Loop CISO Sign-Off | P0 | `grc/risk/docs/RTM.md` |

### M12: GRC Risk: continuity and response (owner: Member 5)
**In the repository:** `grc/risk/`. Design and status per feature: `grc/risk/docs/RTM.md`, `IMPLEMENTATION_CHECKLIST.md`, decisions in `grc/risk/docs/adr/`.

| Feature | Name | Priority | Design and status |
|---|---|---|---|
| M12-01 | BIA Timeline & Data-Loss Constraint Validator | P0 | `grc/risk/docs/RTM.md` |
| M12-02 | Off-Site Resumption Recommender & SLA Auditor | P1 | `grc/risk/docs/RTM.md` |
| M12-03 | CSIRT Escalation & Breach Notification Clock | P1 | `grc/risk/docs/RTM.md` |
| M12-04 | Automated After-Action Review (AAR) Generator | P1 | `grc/risk/docs/RTM.md` |

### 6.13 Bonus modules E01 to E08
E01 (Red), E02 (Blue), E03 (Compliance) belong to their module owners. E04, E05, E07 and E08 are shared and are covered in 6.1 for M01's part. E06 (AI quality gates and provider fallback) has no owner yet. **TEAM TO DECIDE** which bonus items to attempt; the bonus is graded only on an integrated system.

## 7. Non-functional requirements
| Area | Requirement | Evidence |
|---|---|---|
| Performance | Asset API answers in under 500 ms (p95) | About 2 to 3 ms measured; `scripts/chaos.py` |
| Correctness | UUID ids, UTC times, schema checks, 422 on bad input | Tests; `docs/conventions.md` |
| Reliability | Duplicates ignored, late events ordered, an outage of GRC does not lose notifications | Chaos checks; outbox with retry |
| Security | Keys only from the environment; compare keys in constant time; secrets never committed; every write audited; audit log tamper-evident | CI secret scan; `test_audit_chain.py` |
| Privacy | Synthetic data only | A-01; `test_team_contract.py` |
| Interoperability | The same formats in every part | `shared/models/`, `docs/openapi.json` |
| Operability | One command starts the system; health check; a request id on every answer | `docker compose up -d --build --wait`; `/health` |
| Maintainability | Automated tests run on every pull request | `.github/workflows/ci.yml`; 37 tests |

## 8. Verification and release gates
| Gate | Requirement | M01 evidence |
|---|---|---|
| 0 Kickoff (weeks 1 to 2) | One team, repo with protection, secret scanning | Done |
| 1 SRS and canvas freeze (week 4) | SRS, one-page canvas, frozen schemas | This document and `docs/BUSINESS_CANVAS.md`; **schemas not yet approved by all owners** |
| 2 Alpha smoke test (week 9) | `docker compose up` with mock fixtures; API-01 to 03 to 04 exchange | `scripts/smoke_gate2.py` passes locally and in Docker |
| 3 Chaos QA (week 12) | Timeouts, duplicates, drift; demo video; report with ADRs | `scripts/chaos.py` passes; ADRs 0001 to 0006 (M01) and `grc/risk/docs/adr/`; video not recorded yet |
| 4 Final demo | Live demo and individual oral defense | `docs/defense_notes.md` |

## 9. Known limits
- Access is by role key. There is no per-person login and no single sign-on.
- The audit log is tamper-evident, not tamper-proof: someone who deletes the newest rows is not detected unless the latest seal was written down elsewhere. The check prints the latest seal for that purpose.
- Usage numbers are kept in memory and reset when the server restarts.
- The write lock that keeps the audit chain in one line works for one server process.
- The shared field names are M01's proposal and are not yet approved by the other owners.
- The platform has not been tested with the real Red and Blue code, which is not in the repository yet.

## 10. Traceability
M01 requirements to code and tests: `docs/RTM.md`. GRC risk: `grc/risk/docs/RTM.md`. Decisions: `docs/adr/` (0001 to 0006) and `grc/risk/docs/adr/`.
