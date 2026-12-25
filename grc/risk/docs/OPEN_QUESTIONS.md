# Open questions

All are **open**. The SRS does not answer them; nothing here is an instructor decision.

| # | Question | Who decides | Blocks |
|---|---|---|---|
| Q1 | Which course week is it, and what is the deadline? | Member 5 | Planning |
| Q2 | Who receives the `GRC_URL` webhook, Member 4 or 5? Who owns policy exceptions? | Members 4, 5 | Integration, M11-03 |
| Q3 | What counts as a "signed" rationale? **Chosen by Member 5 on 2026-12-24 as a team assumption:** typed name, reason and an HMAC seal that shows later changes. It does not prove who the person was, because the CISO key belongs to a role | Team / instructor | M11-03 |
| Q4 | Targets for MTTD/MTTC/MTTR; synthetic budget; safeguard and site costs. **Built with synthetic sample targets per criticality tier**, in `config/response_targets.json` | Member 5, team | M11-02, M12-02, M12-04 |
| Q5 | Does "AI-assisted" in M10-02 require an LLM? Built with fixed rules, no AI model | Instructor | M10-02 |
| Q6 | **Answered on 2026-12-24 from the text:** two different duties. Law 151/2020 Article 7 and Executive Regulations Article 5 give 72 hours to report to the Center, then three working days from that report to tell the affected people | Closed | M12-03 |
| Q7 | Mostly answered: official tables found for OCTAVE Allegro, MEHARI and EBIOS RM. Still open: the CRAMM matrix comes from a research paper (El Fray 2012), and we have read only the public preview of ISO 27005. Does the university library have either? | Member 5 | M10-01 |
| Q8a | How much does a finding raise a score? The SRS gives no formula. **Chosen by Member 5 on 2026-12-24 as a team assumption:** likelihood of adverse impact becomes Very High. Matching by asset and STRIDE category is also our assumption. The team has not confirmed either | Team | M10-03 |
| Q8b | How much does a containment lower residual risk? **Chosen by Member 5 on 2026-12-24 as a team assumption:** likelihood of initiation goes down one level, once, however many containments there are. Matching by asset and ATT&CK ID is also our assumption. The team has not confirmed either. For a patch see Q15 | Team | M10-04 |
| Q9 | Extra incident fields (message below) | Members 1, 3 | M10-04, M12-03 |
| Q10 | Does "ROI" in M11-02 mean risk reduction only, or a money value too? **Built:** risk reduction only, no money value | Instructor | M11-02 |
| Q11 | Course rules on AI assistance and how to declare it | Instructor | Report |
| Q12 | If a new verified finding with the same ATT&CK ID is detected **after** the containment, should the containment still lower residual risk? **Built as recommended, not confirmed yet:** it stops counting. If the incident has no `contained_at`, it still counts | Member 5, team | M10-04, E08-01 |
| Q13 | Should a completed treatment lower residual risk, and by how much? The SRS gives no rule. Today treatments do not change the level; the optimizer shows an expected level next to it, and a person assesses the risk again | Member 5, team | M11-01, M11-02 |
| Q14 | How do findings and containments change the inputs of the five new methods? **Approved by Member 5 as a team assumption, not confirmed by the team:** the idea of Q8a and Q8b on each method's own input, see `config/evidence_rules.json`. MEHARI differs: a finding also sets prevention to 1, and a containment raises confinement by one | Member 5, team | M10-01, M10-03, M10-04 |
| Q15 | What does a verified patch do to residual risk? **Approved by Member 5 as a team assumption, not confirmed by the team:** a finding whose latest retest is verified stops raising residual risk; inherent risk stays. A person records the retest until the incident format has a patch result (Q9) | Member 5, team | M10-04 |
| Q16 | How is "risk reduction" measured? The SRS gives no formula. **Approved by Member 5 as a team assumption, not confirmed by the team:** the number of levels that drop on the method's own scale, every step equal, one method per run; if two safeguards change the same input, the better value counts once. See `config/treatment_effects.json` | Member 5, team | M11-02 |
| Q17 | Breach clocks: which laws apply to our synthetic bank (Law 151/2020 excludes entities supervised by the Central Bank, except money transfer and exchange companies), the weekend (we use Friday and Saturday), public holidays (none entered), the 24-hour warning, and the end of the law's grace period (sources disagree, so it is not used). The GDPR and the Regulations were read in unofficial copies | Someone with legal knowledge, Member 4 | M12-03 |
| Q18 | Which words make an SLA clause vague or unenforceable? The SRS gives no list. **Built with our own English word lists**, `config/sla_rules.json`. An allowed downtime above the MTD is flagged because it could be one outage | Member 5, team | M12-02 |
| Q19 | CSIRT roles, matrix and escalation. The SRS asks for a matrix but gives none. **Built with five sample roles**, `config/csirt.json` | Member 5, team | M12-03 |
| Q20 | Service criticality. **Built:** a system is at least as critical as the most critical system or service that needs it. A review can be signed only after the incident is resolved. Both rules are ours | Member 5, team | M12-01, M12-04 |
| Q21 | Should a failing control raise a risk, and by how much? The SRS gives no rule. **Built:** it is shown next to the risk and changes no level | Member 5, team | M10-03, M09-04 |
| Q22 | Formats of the two files. **Built**: `compliance-export/0.1` to us and `risk-export/0.1` from us, both proposed. Risks and controls are joined by `risk_id` and `control_id`; one control can belong to several risks | Members 4, 5 | Integration |
| Q23 | Which compliance policy does each after-action recommendation belong to? **Built, not confirmed by Member 4:** a small table in the compliance part. Business continuity and supplier security match none of its policies, so they are listed apart. Should those two policies be written? | Members 4, 5 | M08-03, M12-04 |

## Draft message to Members 1 and 3 (not sent)

> Before we freeze DEP-01, could the incident format get these optional fields?
> `related_finding_ids`, `patch_status`, `patch_verified_at`, `personal_data_affected`, `updated_at`.
> M10-04 needs patching outcomes, and today an incident has containment only and no link to a finding.
> `updated_at` lets GRC ignore an old delivery that arrives after a newer one.
> Also, PATCH sends the same `incident_id` again with new content, so "ignore repeats by ID" in the handoff should say "ignore identical repeats".
