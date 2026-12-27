# Integration (bonus): wiring Red into the shared platform

This is the project **bonus** — connecting Red, Blue and GRC. The teams do **not** import each
other's code; they meet at **one contract**: the shared M01 API (`shared/`, FastAPI on
`http://127.0.0.1:8000`). Red is a **client** of that API.

```
            ┌─────────────────────────── shared M01 API (hub, :8000) ───────────────────────────┐
            │  GET /api/v1/assets/*      POST /api/v1/exercises      POST /api/v1/findings        │
            └───────▲───────────────────────────▲───────────────────────────┬────────────────────┘
                    │ pull assets (API-01)       │ open run (API-02)         │ store + notify
   ┌────────────────┴───────┐                    │                           │
   │  RED ENGINE (this repo)│────────────────────┘                           │
   │  recon → attack → verify│  push verified findings (API-03) ─────────────┘
   └─────────────────────────┘                                   │
                                                 ┌───────────────┴───────────────┐
                                                 │ BLUE: GET /api/v1/findings     │  (reads the same records)
                                                 │ GRC:  notified via the outbox  │  (risk + compliance consume them)
                                                 └────────────────────────────────┘
```

Red finds and **proves** a vulnerability, then posts it to the hub. The moment it is stored, the
hub queues it to GRC (the `outbox`) and Blue can read it with `GET /api/v1/findings`. That single
push is what closes the **Red → Blue → GRC** loop.

## What Red added for integration (Red side only — no teammate code touched)
| Piece | File | Role |
|---|---|---|
| `M01Client` | `redteam/integration/m01_client.py` | allowlist-gated HTTP client: pull assets, open an exercise, post/list findings |
| `ApiSink` | `redteam/report/api_sink.py` | integration-time counterpart of `FileSink`; shapes each `Finding` to the server contract and POSTs it |
| `integrate` command | `redteam/console/cli.py` | runs the whole loop end-to-end |

The platform's `red/` slot was empty (`.gitkeep`); the Red engine now lives there, so the whole
thing builds and runs from the one repository.

## Why it "just works": one source of truth
Red's `Finding` model (`redteam/report/models.py`) was built from day one to match the shared
contract (`shared/models/finding.py`) **field-for-field**: `finding_id`, `exercise_run_id`,
`asset_id`, `title`, `description`, `cwe`, `stride`, `mitre_attack_id`, `cvss_vector`,
`cvss_score`, `severity`, `verified`, `verification_method`, `poc`, `chain_steps`, `detected_at`.
The only adaptation `ApiSink` makes is to reduce each `chain_step` to the `{step, description}`
the server's strict `ChainStep` accepts (the local model also carries `request`/`observation`
evidence, which the contract forbids as extra fields).

Both sides enforce the **anti-hallucination** invariant: the server's `POST /api/v1/findings`
**rejects** any finding with `verified != true` or an empty `verification_method` — exactly the
gate Red already applies, so nothing unproven can cross the boundary.

## Safety is unchanged
The hub runs on loopback (`127.0.0.1:8000`), which is inside Red's hard-coded allowlist. `M01Client`
asserts the allowlist on its own base URL, so a mis-pointed API endpoint is refused just like an
off-scope attack target. Attack traffic still only ever hits the lab copy on loopback.

## Run the live demo (no Docker needed — SQLite)
From the platform root:

```powershell
# 1) keys + a throwaway DB, then start the shared API
python scripts/make_env.py                 # writes .env with RED_API_KEY etc. (or set RED_API_KEY yourself)
$env:DATABASE_URL = "sqlite:///m01_demo.db"
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

```powershell
# 2) in another shell, from red/, run the Red→hub loop
cd red
$env:RED_API_KEY = "<the same key>"
python -m redteam.console.cli integrate --api http://127.0.0.1:8000
```

## Verified live result (2026-12-27)
```
Pulled 12 assets from M01; top GRC-ranked reachable target: payments-api-01 (tier 1, api)
Opened exercise run: 551f8724-…
Verified findings: 17  (rejected unproven: 0)
POST /api/v1/findings -> created 17, duplicates 0
M01 now stores 17 finding(s) for this run.   severities: critical=4, high=7, medium=5, low=1
```
Independent read-back (`GET /api/v1/findings`) returned all 17, including the multi-step chain
`alg=none JWT forgery → BOLA` with its three `chain_steps` intact, every record `verified=true`.
The exercise closed as `completed`. (The full platform also runs under `docker-compose up` with
Postgres + the GRC services; the SQLite path above is the dependency-free way to demo the loop.)

## The loop closes: Blue consumes a Red finding (full triangle, demonstrated live)

The payoff of pushing to the hub: another team can act on Red's findings through the same
contract. Blue's response module (`blue/`, Member 3) reads findings from the hub and runs its
**M07-04 virtual-patch retest** on a SQL-injection finding — exactly the gap Blue's own README
flagged (*"only the sample finding was used, because there are no Red findings yet"*). Now there
are real Red findings, so Blue consumes one end-to-end:

```
RED   → POST /api/v1/findings        (17 verified findings on payments-api-01)
HUB   → stores + queues to GRC (outbox); Blue may read
BLUE  → GET  /api/v1/findings        (reads Red's findings as role soc_analyst)
      → replays the SQLi PoC against its lab shop, switches the web filter on, confirms
        the attack is blocked while a normal search still works  (virtual patch VERIFIED)
      → POST /api/v1/incidents        (incident, containment "virtual patch SQLI-1", executed)
HUB   → now holds Red's finding AND Blue's incident for the SAME asset + run → GRC consumes both
```

**Verified live result:** Blue pulled the findings, retested `GET /orders/search?q=' OR 1=1-- `
→ `200, 3 products` before the filter, rule `SQLI-1` matched, `403` after, normal search still
`200` → *virtual patch verified*; the incident posted back as **created**, `status=executed`,
`approved_by="SOC analyst"`, `tier=1`, its rationale citing Red's `finding_id`. `GET /api/v1/incidents`
confirms it stored against the same asset and exercise run.

### Reproduce the full loop (SQLite, no Docker)
```powershell
# shell A — the hub, with Red + Blue keys and a throwaway DB
$env:RED_API_KEY="red-key"; $env:BLUE_API_KEY="blue-key"; $env:DATABASE_URL="sqlite:///m01_demo.db"
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```
```powershell
# shell B — Red pushes, then Blue reads + retests + reports
cd red;  $env:RED_API_KEY="red-key";  python -m redteam.console.cli integrate --api http://127.0.0.1:8000
cd ..;   $env:BLUE_API_KEY="blue-key"
python scripts/blue_consume_red.py http://127.0.0.1:8000 blue-key red_sqli_for_blue.json   # Blue reads + normalises a Red SQLi PoC
python -m blue.soc patch --finding red_sqli_for_blue.json --by "SOC analyst" --post http://127.0.0.1:8000
```
`blue.soc patch` needs Blue's full requirements (`pip install -r blue/requirements.txt`, incl.
scikit-learn). Blue's retester replays a single `GET …?q=…` request, so `scripts/blue_consume_red.py`
normalises Red's richer PoC (the gate appends verification evidence to it) down to that one request
for the proven injection point.
