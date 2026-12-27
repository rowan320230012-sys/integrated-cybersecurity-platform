# CNC 418 — AI-Powered Autonomous Red Team Engine (Member 2)

Modules **M02 + M03 + M04** of *The Integrated AI-Powered Red–Blue–GRC Cybersecurity
Platform* (Fall 2026, Dr. Muhammad Hataba). Scenario: a **synthetic online-payments
company** (SRS A-01 — all data is invented).

This engine reads asset criticality profiles, ranks targets, runs **context-aware,
multi-step attack chains** against an **isolated lab**, **proves every finding in code**
(0 % unverified findings leave the engine), and exports **JSON + SARIF 2.1.0** in the shared
M01 format. It runs **fully standalone** (network off, its own tests, its own Docker
service). Integration with M01/Blue/GRC is a deliberate *later* phase (SRS A-04).

> ⚠️ **Safety first.** Every outbound request passes a **hard-coded target allowlist**
> (`127.0.0.0/8`, `::1`, `10.10.0.0/16`) that cannot be widened by config. Attacking
> anything else is blocked before a socket opens. Only ever point this at the lab you own.

---

## Quick start (Windows PowerShell)

```powershell
cd red
python -m pip install -r requirements-dev.txt

# see the hard-coded allowlist
python -m redteam.console.cli allowlist

# rank targets by GRC criticality (M02-01)
python -m redteam.console.cli targets

# run a full exercise against the bundled vulnerable lab (loopback), export JSON/SARIF
python -m redteam.console.cli run

# recognise a WAF block and adapt (E01-01 stretch)
python -m redteam.console.cli evasion

# attack an UNSEEN app: discover routes/params by crawling, then probe + verify (M02-05)
python -m redteam.console.cli scan

# BONUS — integrate: pull assets from the shared M01 API and push verified findings back
python -m redteam.console.cli integrate --api http://127.0.0.1:8000   # needs RED_API_KEY

# view the verified findings in the Workspace page
python -m redteam.console.cli workspace    # http://127.0.0.1:8900
```

Or the one-shot demo: `python run_demo.py` (add `--waf` or `--evasion`).

### Test against a REAL app — OWASP Juice Shop
The engine can also attack a real, full-featured web app: a local **OWASP Juice Shop**
(MIT-licensed and built to be attacked legally). The hard-coded allowlist still applies, so
only a copy you run yourself on `localhost` is in scope — a public/third-party site is refused.

```powershell
docker run -d -p 3000:3000 bkimminich/juice-shop   # then open http://localhost:3000
python -m redteam.console.cli juiceshop            # defaults to http://localhost:3000
```

It runs Juice-Shop-specific, verified probes: SQLi login bypass, error-based search SQLi,
`/ftp` directory exposure, exposed `/metrics`, and a SQLi-login → basket-BOLA chain. Every
finding is proven from the live response, so if your Juice Shop version answers differently a
probe simply does not fire (never a false positive).

### Attack an UNSEEN target (no hard-coded routes)
The handout requires the agent to exploit a target it was *not* built around. The `scan`
command proves it is not a thin wrapper: starting from only a base URL, the **crawler**
(`redteam/recon/crawler.py`) discovers injectable parameters from links and forms, and
**`GenericWebModule`** probes each one for reflected XSS and SQL injection — reusing the exact
same verifiers as the tuned modules, so a safe (encoded/parameterised) field is never flagged.

```powershell
# bundled demo: a SECOND vulnerable app ('BlogBox') with routes unlike PayLite's
python -m redteam.console.cli scan

# or crawl+probe any app you run yourself on loopback (allowlist still applies)
python -m redteam.console.cli scan --url http://127.0.0.1:5000
```

The demo app lives in `lab/unseen_app/` and plants a reflected XSS + SQLi in `/catalog`,
an error-based SQLi in `/article`, and an attribute-context XSS in a `/contact` form field —
none of which the PayLite-tuned modules know about, yet the generic engine finds and verifies
all of them (and correctly ignores the one safely-encoded field).

### Integrate with the team platform (BONUS — Red ↔ Blue ↔ GRC)
Red is a **client** of the shared M01 API (`shared/`, loopback `:8000`): it pulls asset profiles,
opens an exercise, and pushes every verified finding to `POST /api/v1/findings`. Once stored, the
hub notifies GRC and Blue can read the same records — one contract, no team importing another's
code. The `integrate` command runs the whole loop; see [`docs/INTEGRATION.md`](docs/INTEGRATION.md)
for the architecture, the live result (17 findings pushed and read back), and how to run it without
Docker (SQLite). Red's `Finding` already matches the shared contract field-for-field, and the
server rejects any unverified finding — the same anti-hallucination gate, enforced on both sides.
The loop is demonstrated end-to-end: after Red pushes, the Blue module reads the findings and runs
its virtual-patch retest on the SQLi finding, posting an incident back to the hub — so one asset
carries both a Red finding and a Blue incident for GRC to consume (Red → Blue → GRC).

### Run the tests (offline)

```powershell
cd red
python -m pytest
```

All tests bind to `127.0.0.1` only — no external network. (See
[`docs/how_my_tests_run.md`](docs/how_my_tests_run.md): the repo's root CI runs only the
root `tests/`, so our tests live in `red/tests/` and run with the command above.)

> Python note: this was built on **Python 3.11** (the shared M01 uses 3.14; per the handoff
> each part may use its own version because parts talk only over HTTP). The Windows Store
> Python has a known `venv`+`ensurepip` bug — if `python -m venv` fails, install into the
> base interpreter with `python -m pip install --user -r requirements-dev.txt`, or use the
> Docker image.

---

## What it does (feature → code map)

| Feature | What it does | Where |
|---|---|---|
| **M04-01** Target allowlist *(built first)* | Deny-by-default; resolves hosts & checks every IP **before connect**; fail-closed; anti-DNS-rebinding | `redteam/safety/allowlist.py` |
| **M02-01** GRC-driven prioritization | Ranks assets by `criticality_tier` + regulatory exposure + reachability, with a written rationale | `redteam/recon/prioritize.py` |
| **M02-02** Web & session | Context-aware XSS, SQLi (error/boolean/**time-based**), SSRF, CORS, clickjacking, **session fixation + insecure cookie flags** | `redteam/attacks/web_*.py`, `web_session_auth.py` |
| **M02-03** Business logic & access control | Horizontal IDOR, price/amount tampering, vertical privilege escalation, **multi-step workflow skipping** | `redteam/attacks/business_logic.py` |
| **M02-04** LLM/ML endpoints | Direct prompt injection, system-prompt leak, insecure output handling, **indirect (stored-content/RAG) prompt injection** | `redteam/attacks/llm_attacks.py` |
| **M02-05** Mobile backend & API | **Ingests OpenAPI/captured-traffic to discover endpoints**, then `alg=none` JWT forgery, BOLA, exposed debug endpoint | `redteam/attacks/mobile_api.py`, `inputs/api_spec.py` |
| **M02-05** Unseen-target generalization | **Crawls an unknown app (links + forms) to discover params with no hard-coded routes**, then verified XSS/SQLi — proves it is not a per-app wrapper | `redteam/recon/crawler.py`, `attacks/generic_web.py` |
| **M03-01** Session & memory store | Cookies, JWTs, CSRF, discovered endpoints, leaked secrets, failed payloads | `redteam/agent/session.py` |
| **M03-02** Context inspector | Finds the exact sink (HTML/JS/attr/URL) and shapes the payload | `redteam/agent/context_inspector.py` |
| **M03-03** Multi-step chain planner | Orchestrates modules; builds an end-to-end chain (debug → alg=none → BOLA) | `redteam/agent/planner.py`, `attacks/mobile_api.py` |
| **M03-04** Loop prevention & rate governor | Step budget, duplicate-payload hashing, throttle | `redteam/agent/governor.py` |
| **M04-02** Programmatic verification | Browser DOM callback (Playwright) / static-exec; OOB listener for blind SSRF; boolean & time SQLi | `redteam/verify/*` |
| **M04-03** Anti-hallucination gate | Only PROVEN candidates become findings; rejections are logged | `redteam/verify/gate.py` |
| **M04-04** JSON & SARIF 2.1.0 export | CWE, STRIDE, MITRE, CVSS, reproducible PoC, ordered `chain_steps` | `redteam/report/sarif.py`, `report/sink.py` |
| **Interop alias** | Same findings re-emitted with the handout's Red→GRC field names (`target_asset`, `cwe_id`, `stride_category`, `mitre_technique_id`, `exploit_status`, `verified_poc`) → `findings_grc_<run>.json` | `redteam/report/sarif.py` |
| **E01-01** WAF/rate-limit evasion *(stretch)* | Detects 403/429, adapts encoding/route/timing, never loops | `redteam/evasion/waf_evasion.py` |

The "AI brain" (`redteam/agent/llm.py`) is a **pluggable planner/explainer**. Default is a
deterministic rule-based planner (no secrets, reproducible, offline). It **plans and
explains only** — it never decides whether a vulnerability exists (SRS A-03). Switch to a
real model (Ollama / an API) by implementing one `Brain` subclass; nothing else changes.

---

## Architecture (5 layers, mapped to the SRS)

```
 UX:           console/cli.py, console/workspace.py
 Business:     agent/planner.py (orchestration), attacks/*, recon/prioritize.py
 Safety/Gov:   safety/allowlist.py (M04-01), agent/governor.py (M03-04),
               verify/gate.py (M04-03)
 Intelligence: agent/llm.py (planner), agent/context_inspector.py,
               verify/* (browser, OOB, blind-SQLi — deterministic proof)
 Integration:  report/sarif.py (SARIF 2.1.0), report/sink.py, inputs/asset_loader.py,
               transport/tagging.py (X-Exercise-Run-ID)
```

Every request funnels through **one** choke point — `transport/http_client.py` — which
enforces, in order: **allowlist → governor → tagging → send → fold cookies into memory.**
No attack module can bypass it.

---

## The multi-step chain (M03-03, mandatory)

```
step 1 (recon)        GET /api/debug         → discloses "alg=none JWTs accepted"   [CWE-489]
step 2 (auth bypass)  forge UNSIGNED JWT sub=s.admin  (no secret needed)           [CWE-287]
step 3 (BOLA)         GET /api/orders/2 with forged token → read the admin's order [CWE-639]
```

Two+ interacting weaknesses combine into account-data disclosure. The final step is the
deterministic proof (an unsigned token reads a victim's object). Each link's evidence is in
`chain_steps` and exported as a SARIF `codeFlow`.

---

## Cross-course integration (LATER — do not build yet, A-04)

Standalone now; when the team starts integration only two small modules change:

* **Inbound (GRC → Red):** swap `inputs/asset_loader.py` to call `GET /api/v1/assets/profile`.
* **Outbound (Red → Blue/GRC):** swap `report/sink.py` `FileSink` → `ApiSink` to
  `POST /api/v1/findings` (JSON or SARIF) with `X-API-Key: <RED_API_KEY>`.

Field names already match the M01 contract (`docs/message_to_member1.md` records the DEP-01
field review to send to Member 1). Traffic is already tagged with `X-Exercise-Run-ID` /
`X-Attack-Stage` for Blue correlation.

---

## Honesty & accountability

* AI assistance was used to help write this code (allowed by the handout). Every module is
  commented to be **defended in the oral exam**; see `docs/adr/` for the key decisions.
* **Sample/synthetic only.** The lab app (`lab/vuln_app/`) is *intentionally vulnerable* and
  must never be deployed. All assets/accounts are invented.
* **No invented results.** Findings come only from real requests the engine made and proved;
  the gate's rejection log shows what was thrown away.
* Check your course's AI-assistance policy and declare use if required.

## Layout

```
red/
  redteam/      engine package (safety, transport, recon, agent, attacks, verify, report, console, evasion)
  lab/          deliberately-vulnerable PayLite app + 'BlogBox' unseen-target app + servers
  fixtures/     synthetic assets.json (M01 field format) + mobile_traffic.har.json (M02-05)
  tests/        offline test suite (72 tests)
  docs/         ADRs, message to Member 1, how tests run
  out/          generated findings_*.json / .sarif / session_*.json
  Dockerfile, docker-compose.red.yml, requirements*.txt, run_demo.py
```
