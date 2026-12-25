# M10, M11, M12: risk management (draft for the report)

Draft written with an AI assistant. Member 5 must check it, put it in own words, and declare the
assistance as the course asks (Q11). All company data is synthetic (SRS A-01).

## What it does
A payment company needs to know which risks matter now, what to do about them within a budget, and
whether it can recover in time. This part keeps a risk register whose levels follow evidence:
a verified attack raises a risk, an executed containment or a tested patch lowers what is left of it.

| Module | Built |
|---|---|
| M10 | Six selectable scoring methods, STRIDE and single points of failure from the asset graph, inherent and residual risk with history |
| M11 | Four treatments, a plan inside a fixed budget, CISO sign-off with a seal |
| M12 | RTO + WRT <= MTD, recovery plans and sites, vendor SLAs, breach clocks, after-action reviews |
| Link | Reads controls and gaps of M08 and M09, and gives back findings, incidents and risks |

## Design decisions
| Decision | Reason | Cost |
|---|---|---|
| Levels are calculated again from all evidence, never edited (ADR 0001) | The same evidence always gives the same level, in any order of arrival | More calculation at each event |
| Own database (ADR 0002) | The part must run alone (SRS A-04) | Data from other parts must be copied |
| Both GRC parts behind one address (ADR 0007) | One sign-in and one menu, and each part still runs alone | The compliance pages keep their own layout in a frame |
| React screens served by the same service (ADR 0006) | One design, answers at once, still works offline | A build step and more packages |
| Every table entry names its source (ADR 0004) | The SRS names methods; tables must not be invented | Slower to add a method |
| Files between the GRC parts, no shared database (ADR 0005) | Each part can be off | Data is as old as the last read |

## Method
- **Scoring.** Each method uses its own published scale. Levels of different methods are never compared or added. They are scoring steps, not complete certified processes.
- **Optimizer.** Integer linear programming (PuLP with CBC). The budget is a hard limit, so no plan can exceed it. The expected effects are typed by a person.
- **Breach clocks.** Deadlines are copied from the law with the article. A duty without a number gets no countdown.
- **Sign-off.** A decision is sealed with HMAC-SHA256. A later change to the row is detected. The seal does not prove who typed the name.

## Example from the demo
From `scripts/demo_data.py`, method NIST SP 800-30, risk "Customer data stolen through the web portal":

| Event | Inherent | Residual |
|---|---|---|
| First assessment | Low | Low |
| Verified SQL injection | High | High |
| Executed containment | High | Moderate |

Containment does not lower inherent risk, because the weakness is still there.

## Verification
The numbers are in `TEST_REPORT.md`, with the list of what was not tested. Optimizer results are
compared with a brute-force search on small cases. Database tests run on SQLite and PostgreSQL.

## Limits
- How many levels a finding or a containment moves a risk is a team rule. The SRS gives none (`OPEN_QUESTIONS.md`).
- STRIDE uses fixed rules, not an AI model. The team must ask the instructor whether that is enough for M10-02 (Q5).
- Findings and incidents come from sample files, not from the live Red and Blue parts.
- A lawyer has not checked the deadlines.
