# Viva preparation

## One-minute explanation
"My module answers three questions for our payment company: what do the regulations require, where do they
overlap, and what are we missing. Each clause is broken into small requirements I call facets. Mappings,
gaps, policies and traceability are all computed from those facets, so every answer can be traced to a clause."

## Follow one example
PCI DSS 3.5.1 and GDPR Art. 32 both contain `crypto.rest`. GDPR Art. 32 also has `crypto.transit`,
`access.least_privilege` and `test.security`. One contains the other, so: **Overlapping**. PCI covers card
data only, so meeting PCI does not protect other personal data.

## Questions and short answers
| Question | Answer |
|---|---|
| Why not use similarity scores? | A score cannot say why. The SRS (M09-02) asks for a reason and clause evidence. |
| How is the relationship decided? | Same facets and scope: Equivalent. Same facets, other scope, or one contains the other: Overlapping. Some shared, both have extras: Partial. None shared: Framework-Specific. (`mapping.compare`) |
| Weakness of that method? | The facets are chosen by a person or by keyword patterns. A wrong tag gives a wrong mapping, so every mapping starts as "proposed" until approved. |
| Where is the AI, and the RAG? | Retrieval is SQLite full-text search (BM25). Generation is an optional local model. It sees only retrieved clauses. No embeddings are used. |
| Is Egypt's law the same as GDPR? | Close, not the same. Art. 12 and 14 also ask for a licence from the Center, and Art. 7 gives three working days to tell people. So these pairs are Overlapping, and "what is still missing" lists them. |
| "The bank shall not keep logs": what happens? | `facets.detect` sees the negation, gives no requirement and shows "a person must read this". |
| One law says 24 hours, the other 72? | For breach reports the shorter limit is stricter, for keeping records the longer one (`mapping.unmet_limit`). Working days are never converted to hours. |
| How do you stop hallucinations? | A quote must be found word for word in the cited clause, else the result is discarded (`llm.quoted`). This checks the quote, not the reasoning. |
| Prompt injection from an uploaded PDF? | Clause text is marked as data, output is restricted to JSON, quotes are checked, and the model can take no action. Marking does not guarantee safety, which is why a person approves. |
| Why a local model? | Licensed texts and documents do not leave the laptop (OQ-01). |
| What happens with an unknown regulation? | It is split at headings; sentences with shall or must become obligations. Unknown ones are shown as "needs a person". |
| What is drift? | A control declared working, but a verified attack shows it failing. SQL injection (CWE-89) marks secure development as drifted. |
| Why are unverified findings ignored? | They are not evidence (SRS M04-03). |
| Gap against drift? | Gap: the control is missing or partial. Drift: it was claimed to work and an attack disproved it. |
| Conflict example (OQ-04)? | PCI keeps logs 12 months; GDPR Art. 17 allows erasure. The same check finds laws that keep business records for years, once such a law is uploaded. Both quotes are shown side by side. The program does not decide. GDPR has a legal-duty exception, but PCI is a contract standard. |
| Does it need the other modules? | No. It reads M01's sample files through `inputs.py` (SRS A-04). It can also read the risk part's findings and risks; then the samples are not used. |
| When does drift end? | When the risk part reports that the retest of the patch passed. Editing the control does not hide it (`analysis.control_states`). |
| What if a reviewer changes a decision? | The new one counts and the earlier one stays in `review_log`. |
| What is not finished? | Read the Limits section of the README. |

## Practise
1. Change CTL-10 in `data/controls.json` to implemented. Predict which gaps disappear, then check.
2. Add a clause in `data/build_core.py`, rebuild, and explain its mappings.
3. Explain `ingest.split_clauses` line by line.

## Be honest about authorship
An AI assistant wrote this code. Follow your course rules on declaring it, and be able to change it yourself.
