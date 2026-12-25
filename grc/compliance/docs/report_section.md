# M08 + M09: compliance (draft for the report)

## Design
Clauses are split into statements tagged with atomic requirements (facets). Mappings, gaps, policies,
traceability and conflicts derive from these tags. SQLite with FTS5 stores and searches. A local model is optional.

## Decisions
**ADR: rule-based mapping, not embeddings.** Status: proposed. Reason: each result must be explainable and
repeatable offline. Cost: the vocabulary is small and hand-made.
**ADR: the model proposes, a person decides.** Status: proposed. Quotes are verified in code; approval needs a name and reason.
**ADR: own database and screen.** Status: proposed. Each course is graded alone (SRS A-04). Cost: a later step must join them.
**ADR: summaries for licensed texts.** Status: proposed. The repository is public. Cost: evidence is our wording until the official copy is uploaded.

## Verification
44 automated tests and 20 browser checks were run with non-local network connections blocked (Python 3.14, Linux).
126 automated tests pass on Windows 10 with Python 3.14.11 (2026-12-25), after the comparison rules were corrected and the link to the risk part was added.
The 20 browser checks were not repeated.
No accuracy figures: extraction and mapping have not been evaluated against an expert-labelled set.
