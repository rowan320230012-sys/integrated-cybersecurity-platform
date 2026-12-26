# Demo: one attack through all parts (5 to 7 minutes)

Everything is synthetic and runs on one computer. Say that at the start. PowerShell, from the repository root.

## Prepare (once, needs the internet)
```
py -3.14 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -r blue/requirements-dev.txt -r grc/risk/requirements.txt
.venv\Scripts\python.exe scripts\make_env.py
.venv\Scripts\python.exe -m grc.risk.scripts.make_signing_key
docker compose -f docker-compose.yml -f docker-compose.integrated.yml up -d --build --wait
docker compose build blue
```

## Show
| Step | Command or screen | What to say |
|---|---|---|
| 1 | http://127.0.0.1:8005, sign in with `GRC_API_KEY` | The risk register and the company's systems with their tiers |
| 2 | `.venv\Scripts\python.exe scripts\e2e_platform.py` | A finding raises the inherent risk; Blue detects, explains and reports; the virtual patch lowers the residual risk |
| 3 | `.venv\Scripts\python.exe -m blue.soc run --auth blue/samples/spray_burst.log --provenance synthetic` | Tier 4 server, two detectors agree: the block is automatic, here as a dry run |
| 4 | `.venv\Scripts\python.exe -m blue.soc run --windows blue/windows_collector/samples/synthetic_events.xml --provenance synthetic` | The domain controller is tier 1: nothing happens without a person |
| 5 | `.venv\Scripts\python.exe -m blue.soc list`, then `approve REQUEST_ID --by "Name"` | The person sees the reason, the features and the log lines before deciding |
| 6 | open a file in `blue_output\briefs` | The analyst's brief: ATT&CK, asset, next steps |
| 7 | the `docker compose run ... --live` line in [blue/README.md](../blue/README.md) | A real iptables block that changes only the container |
| 8 | [blue/evaluation/RESULTS.md](../blue/evaluation/RESULTS.md) | Better detection costs more false alarms; synthetic numbers prove nothing about real traffic |
| 9 | http://127.0.0.1:8005, the risk of step 2, **Timeline** | Finding, containment and residual risk in one list |

Step 2 sends the sample finding from `fixtures/`, because the Red engine does not exist yet. Say so.

## Likely questions
- **Can the language model block something?** No. It only rewords the summary. Actions come from a fixed table, and `response/gate.py`
  is the only place that calls a driver.
- **Can the CISO approve isolating the domain controller?** No. `response/guard.py` is checked again after the approval.
- **Does the run ID help the model?** No. The collectors remove it, and the test `test_run_id_is_only_attached_after_detection`
  shows that two run IDs give the same detections.
- **Is 0.95 a probability?** No. It means that a rule and the model agree.

## Clean up
`docker compose -f docker-compose.yml -f docker-compose.integrated.yml down` keeps the data. Adding `-v` deletes it.
