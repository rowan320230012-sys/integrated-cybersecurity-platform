# GRC Compliance (M08 + M09), Member 4

Stores regulation clauses, maps them across frameworks with written reasons, shows gaps and drift,
drafts policies, registers AI models, traces evidence and flags retention/erasure conflicts.
Runs alone: no M01 server, no other member's code, no internet.

## Run on Windows (PowerShell, from the repository root)
```
powershell -ExecutionPolicy Bypass -File grc\compliance\check.ps1
.venv\Scripts\python.exe -m uvicorn grc.compliance.web:app --port 8004
```
Open http://127.0.0.1:8004

## Run with Docker
```
python scripts/make_env.py
docker compose up -d --build --wait grc-compliance
```
`make_env.py` is needed because the shared compose file requires `POSTGRES_PASSWORD`, although this service does not use it.

## Tests
`python -m pytest -q grc/compliance/tests`. The GitHub check runs only `tests/`, so run this yourself before a pull request.

## Optional local AI
Install Ollama, pull a small model, then before starting: `$env:OLLAMA_MODEL = "<model name>"`.
Without it everything works except AI-written answers and AI mapping proposals.
**Not yet tested with a real model**; tests use a fake one.

## Demo (5 to 7 minutes)
1. Overview: open gaps per framework, drifted controls.
2. Knowledge base: upload `samples/fictional_circular.pdf` as `DEMO` (a made-up circular, say so).
3. Mappings: choose DEMO to PCI-DSS; read one reason and its two quotes; approve it.
4. Gaps: DEMO; point at Article 4, which the program says a person must read.
5. Traceability: CTL-11, from clause to the SQL injection to the risk item.
6. Conflicts: record a decision. Policies and AI models.

Uploaded documents can be removed on the Knowledge base page.

## Documents
`docs/srs_section.md`, `docs/report_section.md`, `docs/viva.md`, `docs/demo_script.md`.

## Features
| ID | Where |
|---|---|
| M08-01 | `data/build_core.py` (47 clauses), `store.py` |
| M08-02 | `ingest.py` |
| M08-03 | `analysis.policies` |
| M08-04 | `registry.py` |
| M09-01, 02 | `mapping.py`, `facets.py` |
| M09-03 | `analysis.gaps`, `analysis.beyond`, `analysis.drift` |
| M09-04 | `analysis.trace` |
| E03-01 | `analysis.conflicts` |

## Limits (say these yourself before an examiner finds them)
- The knowledge base holds selected clauses, **not whole standards**.
- Only NIST 800-53 text is official. Egypt PDPL and GDPR entries are our summaries; PDPL article numbers
  were checked against an unofficial translation, GDPR ones against gdpr-info.eu (unofficial), not EUR-Lex. PCI DSS and ISO entries are
  summaries **not yet checked against licensed copies**.
- Egypt's Executive Regulations (Decree 816 of 2025) are not loaded; upload the official PDF.
- Requirement detection in uploads is keyword patterns. It can miss or mislabel, and Arabic coverage is very
  limited. Some PDFs store Arabic backwards; these are refused when detected, and detection is not certain.
  Test with the official file. Scanned PDFs are refused (no OCR).
- A negated duty ("shall not retain logs") is not counted as a duty; a person must read it. The rules for this are
  word patterns too, so unusual wording can still be misread.
- Time limits are compared between two frameworks, not with our own controls, which do not state any.
- Documents uploaded before the rules in `facets.py` change keep their old result: remove and upload them again.
- No login. The app listens on this computer only. Reviewer names are typed, not verified.
- Company controls, the second set of findings and incidents, and the AI model entries are mock data.

## Working with other members (nothing is connected yet)
- `inputs.py` is the only code that reads other parts' data.
- `/export.json` is a proposed hand-over to Member 5: controls, gaps, traces. Format and `RISK-<control>` ids need agreement.
- Changed outside this folder: only a new service in `docker-compose.yml`.
