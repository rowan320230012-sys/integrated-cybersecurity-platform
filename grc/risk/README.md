# GRC Risk (Member 5): M10, M11, M12

**Status: Stage 0 (setup).** No risk, BIA or optimizer logic exists yet.

Runs standalone from the files in `fixtures/`. It does not call the M01 server.
All data is synthetic (SRS A-01).

| Path | Content |
|---|---|
| `app/ingestion/fixtures.py` | The only place that reads inputs from other members |
| `docs/RTM.md` | Requirement traceability matrix |
| `docs/FIXTURES_REVIEW.md` | What the shared fixtures give us and what they lack |
| `docs/OPEN_QUESTIONS.md` | Decisions still needed, and messages for the team |
| `docs/adr/` | Architecture decisions (proposed) |
| `tests/` | Tests for this part |

## Run the tests
From the repository root, with Python installed:

```
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r grc/risk/requirements.txt
.venv\Scripts\python.exe -m pytest grc/risk/tests -q
```

The repository's automatic check runs only `tests/`, so it does **not** run these tests.
