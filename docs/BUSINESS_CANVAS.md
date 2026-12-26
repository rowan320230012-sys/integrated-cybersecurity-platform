# Business Canvas (one page): Integrated Red-Blue-GRC Platform

Draft 0.1, 2026-12-26, by Member 1. Follows the eight boxes of course SRS section 5. Items marked **TEAM TO CONFIRM** are estimates or choices the whole team must agree on. This is a student project: nothing here is a real price list or a real customer study.

| 1. Problem and status quo | 2. Customers and buyers |
|---|---|
| **Three operating failures**<br>1. Scanners list many findings, miss logic flaws, and give false alarms to the security team.<br>2. Teams that watch several vendors get too many alerts, and a model that cannot say why it raised one.<br>3. Risk registers and compliance sheets go out of date the day a weakness is used or a fix is made.<br><br>**What they use today:** a scanner or manual test, a separate log tool, and a separate risk tool. They are separate, filled by hand, and slow. | **Buyer:** the CISO, the head of information security, or the risk committee of a company that handles payments or personal data.<br>**Daily users:** security testers, SOC analysts, risk and compliance officers, a platform administrator.<br>**First market (assumption):** payment companies and small banks in Egypt and the region, who must follow PCI-DSS and the Egyptian Personal Data Protection Law. **TEAM TO CONFIRM** |

| 3. Unique value | 4. Solution and technical moat |
|---|---|
| One system that proves a weakness is real, contains the attack with a reason a person can read, and updates risk and compliance from both, so the board sees the current picture. | 1. Red finds and **proves** weaknesses; unproven ones are refused (M02 to M04).<br>2. Blue detects across vendors, explains each alert, and contains safely with a human gate (M05 to M07).<br>3. GRC maps regulations, recalculates risk live, optimizes the budget, and records signed decisions (M08 to M12).<br>4. Shared base (M01): one set of formats, role access, a tamper-evident audit log, and one trace view.<br>**Moat:** the closed loop. A proven exploit and a contained incident feed the same risk number and budget decision. |

| 5. Key metrics | 6. Cost structure |
|---|---|
| **Red:** share of findings with proof (target 100%); chain length of at least 2.<br>**Blue:** MTTD, MTTC, MTTR; precision, recall and F1 on a labelled set.<br>**GRC:** BIA rule RTO + WRT <= MTD holds for every asset; time from event to updated risk.<br>**Platform (measured, M01):** asset API p95 about 3 ms (limit 500 ms); 100 simultaneous writes accepted; audit chain unbroken; 37 automated tests pass. | **Run cost of the demo:** a laptop and Docker. M01 itself calls no AI model, so its model cost is 0.<br>**AI cost per action (course template figures, not measured by us; replace with each member's own numbers):** Red campaign about 45k tokens in and 12k out, about $0.18 per run; Blue triage about 4k tokens, about $0.01 per incident; GRC regulation ingestion about 80k tokens, about $0.30 per document. **TEAM TO CONFIRM**<br>**Metering:** the admin page shows calls, errors, response time and a synthetic cost per API; the cost rate is invented ($0.50 per 1,000 calls, adjustable). |

| 7. Revenue streams | 8. AI governance, trust and compliance |
|---|---|
| **Main model:** yearly subscription by number of monitored assets, with a higher tier for response connectors (an assumption for the course).<br>**Add-on:** usage-based charge for AI-heavy actions such as a Red campaign or a regulation ingestion, using the metering of E05-01.<br>**Not claimed:** no prices, no customers, no market size. We have no data for them. | **Privacy:** all data is synthetic; nothing personal goes to an external model; a local model is optional (A-01).<br>**Safety:** Red may attack only an allowlist (M04-01); containment passes a self-DoS check and a human gate (M07); CISO signs acceptances (M11-03).<br>**AI is never the only authority** for a finding, a calculation or an approval (A-03).<br>**Audit:** every write is recorded in a log that shows if a row was changed or removed (E04-01).<br>**Limits we state:** no single sign-on; the log is tamper-evident, not tamper-proof. |

## Where each statement is proven
| Statement | Evidence |
|---|---|
| Unverified findings refused | `tests/test_findings_incidents.py` |
| p95 of the asset API | `scripts/chaos.py`, `docs/TEST_REPORT.md` |
| Audit chain detects change or removal | `tests/test_audit_chain.py` |
| Usage and synthetic cost | `tests/test_usage_and_runs.py`, Workspace "Usage" |
| Red, Blue, GRC parts | each owner's documents; Red and Blue are not in the repository yet |
