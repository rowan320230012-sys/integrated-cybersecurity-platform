# integrated-cybersecurity-platform

Shared infrastructure (M01) for the Red, Blue and GRC platform.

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
python scripts/smoke_gate2.py   # server must be running
python scripts/chaos.py         # server must be running
```

Secret scanning needs gitleaks installed, then `pre-commit install`.
To send notifications to GRC, set `GRC_URL` in `.env`.

## Standalone first, integration last
Red, Blue and GRC are each built and defended on their own, using sample files from `fixtures/` and the shared formats. This shared API is the integration step, added after each part works alone and never at the cost of finishing it. Scenario: see `docs/scenario.md`.
