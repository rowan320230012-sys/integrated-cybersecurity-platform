# integrated-cybersecurity-platform

Red, Blue and GRC on one shared API. The company and all data are synthetic; use it only in a lab.

| Part | Folder | State |
|---|---|---|
| Shared API (M01) | `shared/`, `main.py` | works |
| Red (M02-M04) | `red/` | **missing**, sample findings are used |
| Blue (M05-M07) | [blue](blue/README.md) | works on synthetic data |
| GRC compliance (M08-M09) | [grc/compliance](grc/compliance/README.md) | works |
| GRC risk (M10-M12) | [grc/risk](grc/risk/README.md) | works |

State of every requirement: [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md). Demo: [docs/DEMO.md](docs/DEMO.md).

## Run locally
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
python scripts/make_env.py
uvicorn main:app --reload
```
API docs: http://127.0.0.1:8000/docs . Role views: http://127.0.0.1:8000/workspace

## Run with Docker
```
python scripts/make_env.py
docker compose up -d --build --wait
```

## Check
```
python -m pytest -q
python -m pytest -q blue        # after pip install -r blue/requirements-dev.txt
python scripts/smoke_gate2.py   # server must be running
python scripts/chaos.py         # server must be running
```

Secret scanning needs gitleaks installed, then `pre-commit install`.
To connect all parts, see "Integrated mode" in `docs/integration_guide.md`.

## Standalone first, integration last
Red, Blue and GRC are each built and defended on their own, using sample files from `fixtures/` and the shared formats. This shared API is the integration step, added after each part works alone and never at the cost of finishing it. Scenario: see `docs/scenario.md`.
