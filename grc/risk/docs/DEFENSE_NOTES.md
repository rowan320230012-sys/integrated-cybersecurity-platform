# Defense notes: stages 0 to 7

## The path of one finding
1. `app/api/findings.py`: checks the key, and Pydantic checks the format with M01's `Finding` model.
2. `app/services/findings.py`: refuses unverified findings, stores the finding, links it to matching risks.
3. `app/services/assessments.py`: collects all evidence for the risk and adds a new history row.
4. `app/domain/methodologies/nist.py`: applies our rules and looks up the NIST tables. No database here.

An incident takes the same path through `app/api/incidents.py` and `app/services/incidents.py`.

## Example to calculate by hand
A person chooses: initiation Moderate, adverse impact Low, impact High.

| Step | Table G-5 | Table I-2 | Level |
|---|---|---|---|
| Start | Moderate, Low = Low | Low, High = Low | Low |
| After a verified finding | Moderate, **Very High** = High | High, High = High | Inherent **High** |
| After an executed containment | **Low**, Very High = Moderate | Moderate, High = Moderate | Residual **Moderate** |
| After a verified patch too | Low, **Low** = Low | Low, High = Low | Residual **Low**, inherent still **High** |

## One example per method (M10-01)

| Method | Chosen | Result |
|---|---|---|
| OCTAVE Allegro | Reputation medium, financial low, productivity low, safety low, fines high; probability medium | 4x2 + 5x1 + 3x1 + 1x1 + 2x3 = **23**, then Pool 2 (the report's own example) |
| CRAMM | Asset 9, threat High, vulnerability Medium | **6**. After a finding, vulnerability High: **7**. After a containment, threat Medium: **6** |
| MEHARI | Voluntary, confidentiality; exposure 3, impact 3; dissuasion 1, prevention 4, confinement 4, palliation 1 | Inherent: grid (3, 3) = **3**. Residual: likelihood 1, impact 2, grid = **1** |
| EBIOS RM | Severity G2, likelihood V1 | **Low**. After a finding, V4: **High**. After a containment, V3: **Moderate** |
| ISO 27005 | Likelihood Low, consequence Moderate | **Low**, within the acceptance limit |

## BIA example (M12-01)
MTD is 60 minutes.

| RTO | WRT | Sum | Result |
|---|---|---|---|
| 45 | 15 | 60 | Accepted, margin 0: the rule allows equal |
| 45 | 16 | 61 | Refused, nothing saved |

## CISO sign-off (M11-03)
1. Accept, or ask for a policy exception: the request starts as `PENDING_CISO_APPROVAL`.
2. Only role `ciso` can decide, once, with a name and a reason. An admin gets 403.
3. The service calculates an HMAC-SHA256 over the whole decision with a secret key and stores it.
4. Each time the decision is shown, the HMAC is calculated again. A different result means a change.

To demonstrate: sign an acceptance, change `rationale` directly in the database, open the approval again.

## Budget optimizer (M11-02)
To calculate by hand, with CRAMM. Residual levels now: Portal 6, Mail 6, Backup 3.

| Safeguard | Cost | Levels it drops | Link |
|---|---|---|---|
| WAF | 3000 | Portal 6 to 5 = 1 | |
| MFA | 4000 | Portal 6 to 5, Mail 6 to 5 = 2 | |
| Phishing monitoring | 2000 | Mail 1 | requires MFA |
| Outsourced mail | 5000 | Mail 6 to 3 = 3 | not with MFA |
| Stop backup | 1000 | Backup 3 to 2 = 1 | |

Budget 6000: Outsourced mail + Stop backup = 4 levels for 6000. MFA + Stop backup gives only 3 for 5000. Budget 7000 gives the same plan, because the extra 1000 buys nothing.

- **Does the plan start by itself?** No. A person names who is responsible and by when, and presses the button. The risk level stays until the risk is assessed again.
- **Why is a plan sometimes refused?** A risk was assessed again or a safeguard was retired after the run, so its calculation is no longer true.
- **Why not take the best ratio first (greedy)?** It can miss the best plan: `test_the_best_ratio_is_not_always_the_best_plan`.
- **How do you know it is the best?** 60 random cases equal a brute force that tries every combination.
- **Why packages per risk?** Two safeguards on one risk do not simply add up. Each combination is looked up in the method's table first.

## Likely questions

| Question | Short answer |
|---|---|
| Why not likelihood x impact for all? | The methods do not work that way: OCTAVE ranks impact areas, CRAMM has three inputs, MEHARI has reduction factors |
| Can I compare Pool 1 with seriousness 4? | No. Each scale has its own meaning, so the register groups risks by method |
| Where is the CRAMM table from? | A 2012 research paper, because the manual is not public. Another paper prints a different one |
| Is it ISO 27005 compliant? | No claim. It follows the process, with our criteria and NIST's table. The full standard was not read |
| Is dc-01 really a SPOF? | A possible one: 8 assets need it. The asset file does not say if a standby exists |
| Where is the AI in the threat model? | There is none. Fixed rules, so the answer is always the same. Whether an AI is required is an open question (Q5) |
| Is this rule from NIST? | The tables are. How far a finding raises or a containment lowers a level is our team assumption, in `config/evidence_rules.json` |
| Why does containment not lower inherent risk? | The weakness is still there. Blocking an IP does not patch the page |
| Containment or patch, what is the difference? | Containment makes the attack harder to start, so one input drops one level. A verified patch removes the weakness, so the finding stops raising residual risk |
| Who says a patch worked? | A CISO or admin records a retest with time and evidence. The team's incident format has no patch result yet (Q9) |
| Why recompute instead of adding points? | A repeated message would add twice. Recomputing from stored evidence gives the same answer every time |
| What if the same message comes twice? | Identical: ignored. Finding with other content: refused with 409. Incident with other content: an update |
| What if an older incident version arrives late? | Ignored if it lacks a time we already have. Otherwise we cannot tell without `updated_at` (Q9) |
| What if the attack works again after containment? | A linked finding with the same ATT&CK ID detected later stops the containment from counting |
| Why is RPO not in the sum? | RTO and WRT are time after the outage. RPO looks back from the outage: how much data may be lost |
| What if someone skips your code and writes to the database? | The database has the same rule as a CHECK constraint and refuses |
| Is the seal a real signature? | No. It shows changes. It does not prove the person, because the CISO key belongs to a role |
| Who could forge a seal? | Someone who has both the database and `GRC_SIGNING_KEY`. Deleting a whole row is not detected either |
| Can an approval be skipped? | Three barriers: the service has one way out, the database refuses incomplete decisions, and the seal shows direct changes |
| Does an AI decide the level? | No. A person chooses the inputs and plain tested code does the lookup (SRS A-03) |
| Where does 72 hours come from? | GDPR Article 33(1), and Article 7 of Egypt's Law 151/2020. Each rule in `config/breach_rules.json` names its article |
| Why is there no countdown for GDPR Article 34? | The law says "without undue delay" and gives no number, so we do not invent one |
| Is the PDPL 72 hours or three days? | Both, for different people: 72 hours to the Center, then three working days from that report to the affected people |
| Does the system send the notice? | No. A person sends it and records it. The system tracks the time |
| Why save an invalid recovery plan? | So the problem stays visible. An invalid BIA is refused, because it would be the reference for everything else |
| Why does 99.5% uptime fail? | It allows 216 minutes of downtime in 30 days. That could be one outage, and the MTD is 60 |
| Does an AI write the After-Action Review? | No. Fixed rules, and every recommendation shows the fact behind it |
| What if a time is missing? | The metric is "not available". It is never guessed or counted as zero |
| Why PostgreSQL and SQLite? | PostgreSQL is a real server database. SQLite needs no setup. All database tests run on both |
| Can someone change the history? | Our code refuses. A database administrator still could, so it is not tamper-evident |
| Why link by file and not by one database? | Each part runs and is tested alone. If compliance is off, risk keeps its last copy |
| What does compliance get from risk? | Verified findings with their retest, incidents, risks with controls and treatments, and signed exceptions. It uses them for drift and for the end of its trace |
| When does drift end? | When the retest of the patch passes. Typing a better state for the control does not hide it |
| Why a separate key for that? | It can read one file. It cannot see other endpoints, change anything or sign in |
| Is the dashboard a risk score? | No. It counts per method, because levels of different methods cannot be added |
| Where does the timeline come from? | From rows that are already stored: history, links, audit log, signatures. It has no table of its own and makes no score |
| Why is the timeline sorted by recorded time? | That is the order in which the levels changed. The time the sender reports is shown next to it, and it can be earlier |
| Can the timeline show an old state of an incident? | No. Only the newest state is stored, so the page says "newest known". The levels of each moment are kept |
| Does a failing control raise the risk? | No. The SRS gives no rule, so we show it and a person decides (Q21). The verified finding behind it does raise the risk (M10-03) |
| Who links a control to a risk? | A person. The system only suggests a control when both parts name the same `finding_id` |
| Are the two parts one program now? | One address, one sign-in and one menu, but two services with two databases. If compliance stops, the risk pages still work |
| Does the update button change a risk level? | No. It exchanges facts. A finding changes a level only when it reaches the risk part itself |
| Does the React interface calculate anything? | No level and no plan. It sends the inputs and shows what the API answers. The BIA form shows a preview, and the server decides |
| Where is the key kept in the browser? | Nowhere. It is sent once; then the browser has a random cookie that scripts cannot read |
| Why the header `X-GRC-UI`? | Another website cannot add it, so it cannot change data in the name of a signed-in person |
| Who may see and change risks? | Roles `ciso` and `admin`. The webhook key can only send events |

## Limits to say openly
- Risk reduction is counted in levels, our own choice (Q16): 7 to 6 counts the same as 3 to 2. The expected values are typed by a person, so the plan is only as good as they are.
- The SLA scan looks for words in English. It does not understand a contract and is not legal advice (Q18).
- Breach clocks track deadlines; whether a law applies is a person's decision (Q17). Response targets are synthetic (Q4).
- PDF reports use a font without Arabic letters. Such letters appear as ? with a note, and the JSON report keeps them.
- Six methods exist as scoring steps, not as full certified processes. CRAMM has a secondary source, and the ISO 27005 criteria are ours.
- Patch results are typed in by a person. They do not come from Blue automatically, because the shared incident format has none.
- The audit log records the role, not a person, because the shared keys belong to roles.
- All data is synthetic, and only the compliance part is connected. Findings and incidents still come from sample files, not from Red and Blue.
