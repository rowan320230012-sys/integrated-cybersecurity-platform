# How my tests run

The handoff says the repository's automatic check "installs only the root requirements and
runs only `tests/`" (the repo root `tests/`). My tests live in **`red/tests/`**, so they are
not picked up by that root run by default. Here is how mine run:

## Locally (what I use)
```powershell
cd red
python -m pip install -r requirements-dev.txt
python -m pytest
```
`pytest.ini` sets `testpaths = tests`; `tests/conftest.py` puts `red/` on `sys.path` so
`import redteam` and `import lab` resolve. Every test binds to `127.0.0.1` only, so the suite
passes with the network off.

## In Docker
```powershell
docker build -t red-engine ./red
docker run --rm red-engine python -m pytest
```

## To include these in the repo's CI (ask the team first — do not change shared config alone)
Option A — add a step that runs them from the subfolder:
```yaml
- run: pip install -r red/requirements-dev.txt && (cd red && python -m pytest)
```
Option B — point the existing collector at the folder: `pytest red/tests`.

I kept my part self-contained so it can be graded standalone; wiring it into the shared CI is
a team decision for the integration phase.
