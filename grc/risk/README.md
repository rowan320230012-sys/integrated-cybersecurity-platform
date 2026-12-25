# GRC Risk (Member 5): M10, M11, M12

**Status: stages 1 to 8 done, and the dashboard.** Risk register, audit log, six selectable risk methods, STRIDE and SPOF, verified Red findings that raise it, executed Blue containments that lower residual risk, the BIA rule RTO + WRT <= MTD, four treatments, a budget optimizer, CISO approvals, recovery plans and sites, vendor SLAs, breach clocks and After-Action Reviews in PDF and JSON, with screens for all of these.
Patch results are recorded by hand, because the shared incident format has none. Progress: `docs/IMPLEMENTATION_CHECKLIST.md`.

Runs standalone from the files in `fixtures/` and never calls the M01 server. It exchanges data with the compliance part (M08, M09) when a person asks, but does not need it.
All data is synthetic (SRS A-01).

| Path | Content |
|---|---|
| `app/main.py`, `app/config.py` | FastAPI app and settings |
| `app/api/` | Endpoints |
| `frontend/` | The React screens, served under `/app/` |
| `app/web/` | Serves the React build, the older Jinja2 pages under `/ui`, and browser sign-in |
| `app/services/` | Rules, and saving a change with its audit row |
| `app/domain/methodologies/` | Six scoring methods: calculation only, no database |
| `app/domain/threat_model.py` | STRIDE and SPOF from the asset graph |
| `app/domain/treatment_effect.py`, `app/domain/optimizer.py` | Estimated residual risk, and the budget optimizer |
| `app/domain/recovery.py`, `sla.py`, `breach.py`, `aar.py`, `report.py` | M12: plans and sites, SLA checks, breach clocks, response times, PDF |
| `config/` | Method tables with their source, and our own rules |
| `app/db/` | SQLAlchemy models and session |
| `app/schemas/` | Pydantic input and output |
| `app/ingestion/` | The only place that reads inputs from other members: `fixtures.py`, `compliance.py` |
| `sample_data/compliance_export.json` | A file made by the compliance part from its mock data, for a demo without it |
| `migrations/` | Alembic database migrations |
| `scripts/local_postgres.py` | Local PostgreSQL without Docker |
| `scripts/demo_data.py` | Fills an empty register with one synthetic story, for the demo |
| `scripts/chaos.py` | Disturbs a running service and checks that nothing breaks (Gate 3) |
| `Dockerfile`, `Dockerfile.dockerignore` | The image, and what may enter it |
| `docs/` | RTM, checklist, open questions, fixture review, ADRs, database, test report, defense notes, `openapi.json` |

## Set up once
From the repository root, in PowerShell:

```
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r grc/risk/requirements-dev.txt
.venv\Scripts\python.exe scripts/make_env.py
.venv\Scripts\python.exe -m grc.risk.scripts.make_signing_key
```

`make_env.py` writes random keys to `.env`. Never commit that file. This part uses `GRC_API_KEY` (role `ciso`) and `ADMIN_API_KEY`. The last command adds `GRC_SIGNING_KEY` for sealing CISO decisions, and `GRC_COMPLIANCE_KEY`, with which the compliance part can read one file from us and nothing else. Keep the first: without it, earlier seals cannot be checked.

## Run
**Terminal 1**, leave it open:

```
.venv\Scripts\python.exe grc/risk/scripts/local_postgres.py
```

**Terminal 2:** paste the `$env:GRC_DATABASE_URL = ...` line that terminal 1 printed (the port changes at every start), then:

```
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

Run the `alembic` line again after every update of the code. If you forget it, the service answers 503 and says so.

Open http://127.0.0.1:8005 and sign in with your `GRC_API_KEY`. The screens work with the network off.
The API page, http://127.0.0.1:8005/docs, needs the internet because FastAPI loads its design from there. Press **Authorize** and paste the same key.
Without `GRC_DATABASE_URL` the service uses the SQLite file `grc/risk/grc_risk.db`.

## React screens
Docker builds them, so nothing extra is needed with `docker compose`. Without Docker images for the service, build once (needs Docker and the internet, not Node):

```
docker run --rm -v "${PWD}/grc/risk:/w" -v grc-risk-node-modules:/w/frontend/node_modules -w /w/frontend node:24-alpine sh -c "npm ci && npm run build"
```

Then http://127.0.0.1:8005 opens the React screens. Without a build it opens the older pages at `/ui/dashboard`. For the interface tests, use `npm ci && npm test` in the same command. After a change of the API, run `scripts/export_openapi.py` first, because the types come from that file. Guide in Arabic: `docs/FRONTEND_GUIDE_AR.md`. Decision: `docs/adr/0006-react-interface.md`.

## Run with Docker
On Windows, double-click `grc/risk/START_PROJECT.cmd`: it starts Docker Desktop and both GRC parts, and opens http://127.0.0.1:8005. `STOP_PROJECT.cmd` stops them and keeps the data. Or by hand:

After the four lines of "Set up once" (they write the keys to `.env`), from the repository root:

```
docker compose up -d --build --wait grc-risk
```

This starts `grc-risk` and its own PostgreSQL `grc-risk-db`, runs the migrations, and serves http://127.0.0.1:8005. It starts no other part of the platform and has its own Docker network. The data stays in the volume `grc-risk-data`, separate from `grc_risk.db`. `docker compose up -d --build --wait grc-compliance` starts the compliance part on port 8004. Started together, the two can read each other over `grc-link-net`: use the buttons on their screens. This was run in containers on 2026-12-25.

GitHub's check builds the images and starts all services on every pull request. They were also run on our own laptop with Docker Desktop. See `docs/TEST_REPORT.md`.

## Demo data
Use a new database, so that your own data stays as it is. First terminal:

```
$env:GRC_DATABASE_URL = "sqlite:///grc_demo.db"
.venv\Scripts\python.exe -m alembic -c grc/risk/alembic.ini upgrade head
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

Second terminal: `.venv\Scripts\python.exe -m grc.risk.scripts.demo_data`. It prints how the level of one risk changes with a finding and a containment, and fills every screen. All of it is synthetic. It stops if the register already has a risk. The first screen, **Dashboard**, then shows what needs a person. It only counts; it makes no new score.

## One platform with the compliance part
`docker compose up -d --build --wait grc-risk grc-compliance`, then open only http://127.0.0.1:8005 and sign in once. The menu has the risk pages and, under **Compliance**, the pages of M08 and M09. **Controls and risks** has one button, **Update both parts**. Each part keeps its own container, database and code: `docs/adr/0007-one-address.md`.

## Link to the compliance part (M08, M09)
Start the compliance part in one terminal, and this service in another, each with the address of the other. Both read `GRC_COMPLIANCE_KEY` from `.env`:

```
$env:RISK_URL = "http://127.0.0.1:8005"
.venv\Scripts\python.exe -m uvicorn grc.compliance.web:app --port 8004
```

```
$env:COMPLIANCE_URL = "http://127.0.0.1:8004"
.venv\Scripts\python.exe -m uvicorn grc.risk.app.main:app --port 8005
```

1. Open **Compliance** and press **Get the newest data**. Without the other part, upload `grc/risk/sample_data/compliance_export.json` there.
2. Open a risk and link the control that should reduce it. If a finding on the risk is also the evidence against a control (same `finding_id`), that control is suggested.
3. The risk now shows the control, its state and the clauses it serves. An open breach case shows the control behind each notice, and a policy exception can name a policy of that part.
4. The other way: in the compliance part, open **Risks** and press **Get the newest data from the risk part**. It then uses our findings and incidents for drift, shows our risks at the end of its trace, shows signed policy exceptions, and lists the advice of our after-action reviews next to the policy it is about. Without a connection, download `risk_export.json` on our Compliance screen and upload it there.

| From | To | What |
|---|---|---|
| Compliance | Risk | Controls with their state, clauses, policies, gaps |
| Risk | Compliance | Verified findings and their patch result, incidents, risks with levels, linked controls and treatments, signed policy exceptions, policy advice of the newest after-action review of each incident (marked draft or signed) |

Nothing is read until a person asks. If the other part is off or sends something wrong, the last good copy stays. A control changes no risk level, because the SRS gives no rule for it (Q21). Why it works this way: `docs/adr/0005-compliance-link.md`.

## Chaos checks (Gate 3)
`scripts/chaos.py` adds synthetic rows, so run it on a throwaway copy, never on your demo data. Stop the normal service first, because both use port 8005:

```
docker compose -p grc-chaos up -d --build --wait grc-risk
.venv\Scripts\python.exe -m grc.risk.scripts.chaos
docker compose -p grc-chaos down -v
```

The last line deletes only the data of the copy named `grc-chaos`. Without Docker, `python -m pytest grc/risk/tests/test_chaos.py` does the same on temporary databases, and also kills the server and cuts and freezes the database.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Database reachable and at the newest migration? No key needed |
| `POST /api/v1/compliance/sync` | Both parts read each other's newest file |
| `/compliance/...` | The pages of the compliance part, for a signed-in person |
| `POST`, `GET`, `DELETE /api/v1/session` | Sign-in, role and sign-out of the React screens |
| `GET /api/v1/treatments` | Every treatment, newest first |
| `GET /api/v1/recovery/rules` | Document names and site types for the forms |
| `GET /api/v1/assets` | The shared assets, from `fixtures/assets.json` |
| `POST /api/v1/risks` | Create a risk register entry |
| `GET /api/v1/risks`, `GET /api/v1/risks/{risk_id}` | Read entries |
| `GET /api/v1/methodologies` | Methods with their tables, weights, steps and source |
| `GET /api/v1/threat-models`, `GET /api/v1/threat-models/spof` | STRIDE categories and possible single points of failure |
| `POST /api/v1/risks/{risk_id}/recalculate` | Assess a risk; adds a history row |
| `GET /api/v1/risks/{risk_id}/history` | All assessments, newest first |
| `POST /webhooks/finding` | Receive a verified finding. Key: `GRC_WEBHOOK_KEY` if set, or `ADMIN_API_KEY` for a demo |
| `GET /api/v1/findings?unlinked=true` | Findings that match no risk and need a person |
| `POST /api/v1/risks/{risk_id}/findings` | Link a finding by hand |
| `POST /api/v1/findings/{finding_id}/patch` | Record the retest of a patched finding: `verified` or `failed` |
| `POST /webhooks/incident` | Receive an incident or its update. Same keys as for findings |
| `GET /api/v1/incidents?unlinked=true` | Incidents that match no risk and need a person |
| `POST /api/v1/risks/{risk_id}/incidents` | Link an incident by hand |
| `POST /api/v1/bia/assess` | Save recovery times; refused if RTO + WRT > MTD |
| `GET /api/v1/bia`, `GET /api/v1/bia/{asset_id}/history` | Times in use for every asset, and earlier ones |
| `POST /api/v1/risks/{risk_id}/treatments`, `GET` the same | Mitigate, transfer, avoid or accept |
| `POST /api/v1/treatments/{treatment_id}/status` | Start, complete or cancel; not for accept |
| `POST /api/v1/safeguards`, `GET` the same | Possible safeguards with cost, expected inputs, `requires` and `excludes` |
| `POST /api/v1/safeguards/{safeguard_id}/retire` | Stop using a safeguard; it is never deleted |
| `POST /api/v1/treatments/optimize` | The best plan within a budget, with reasons |
| `GET /api/v1/optimizations`, `GET /api/v1/optimizations/{optimization_id}` | Earlier runs |
| `POST /api/v1/optimizations/{optimization_id}/treatments` | Start the chosen "mitigate" safeguards of a run as planned treatments |
| `POST /api/v1/policy-exceptions` | Ask for a policy exception |
| `GET /api/v1/approvals`, `GET /api/v1/approvals/{approval_id}` | Requests, decisions and seal checks |
| `POST /api/v1/approvals/{approval_id}/decision` | Approve or reject; role `ciso` only |
| `POST`, `GET /api/v1/business-services`, `POST .../{service_id}/retire`, `GET /api/v1/criticality` | Business services, and how critical each system is |
| `POST`, `GET /api/v1/recovery-plans`, `GET .../{asset_id}` | Save, check and list recovery plans |
| `POST /api/v1/recovery/recommend`, `GET /api/v1/recovery/recommendations` | The cheapest site that meets MTD, RPO and budget |
| `POST`, `GET /api/v1/vendors`, `GET .../{vendor_id}`, `POST .../{vendor_id}/retire` | Vendors |
| `POST /api/v1/vendors/{vendor_id}/sla`, `.../sla/file`, `.../measurements` | SLA as text or as a .txt or .pdf file; measured downtime |
| `GET /api/v1/breach-rules` | Every notification duty with its article |
| `POST /api/v1/incidents/{incident_id}/breach-clocks`, `POST`, `GET /api/v1/breaches`, `GET .../{case_id}` | Breach cases and their clocks |
| `POST /api/v1/breaches/{case_id}/assessment`, `.../notices`, `.../close` | Change the facts, record a sent notice, close |
| `GET /api/v1/csirt`, `PUT /api/v1/csirt/{csirt_role}` | Role matrix and people |
| `POST /api/v1/incidents/{incident_id}/aar`, `GET /api/v1/aars`, `GET .../{aar_id}`, `POST .../{aar_id}/sign` | After-Action Reviews; only role `ciso` signs |
| `GET /api/v1/aars/{aar_id}/report.pdf`, `.json`, `GET /api/v1/reports/continuity.pdf`, `.json` | Reports |
| `GET /api/v1/response-times` | Mean MTTD, MTTC, MTTR |
| `GET /api/v1/compliance` | Controls and gaps of the compliance part, with the risks linked to each control |
| `POST /api/v1/compliance/refresh`, `.../file` | Read them from `COMPLIANCE_URL`, or upload the saved file |
| `GET /api/v1/compliance/evidence` | Our file for the compliance part. Key: `GRC_COMPLIANCE_KEY`, or role `ciso` or `admin` |
| `GET /api/v1/dashboard` | What needs a person, and risks by method and level |
| `GET /api/v1/risks/{risk_id}/timeline` | The story of one risk, oldest first: findings, levels, containment, treatments, reviews |
| `GET`, `POST /api/v1/risks/{risk_id}/controls`, `DELETE .../{control_id}` | Controls linked to a risk |
| `GET /api/v1/audit-log` | Who did what |

## The six methods (M10-01)
Each method has its own inputs, its own table and its own scale. Levels of different methods cannot be compared, and changing the method adds a new history row.

| Method | How the level is found | Where the table comes from |
|---|---|---|
| NIST SP 800-30 | Two lookups, G-5 then I-2 | Official document |
| ISO/IEC 27005 | The ISO process, then an evaluation against an acceptance limit | Process from ISO's public preview. **The criteria are ours:** NIST Table I-2 and the limit Low |
| OCTAVE Allegro | Sum of rank x impact value, then score and probability give a pool | Official report; the ranks and the matrix are its printed examples |
| CRAMM | One lookup: asset value, threat, vulnerability | **A research paper, not the manual**, which is not public. Another paper prints a different matrix |
| MEHARI 2010 | Seriousness grid; residual risk first goes through the STATUS-P and STATUS-I grids | Official documents |
| EBIOS Risk Manager | Position on a severity and likelihood grid | Official guide, printed as an example |

These are scoring steps, not certified use of the methods. The Methods page shows every table, the steps we cover and the limits. To compare 494 entries with the source PDFs (not in this repository; the addresses are in `config/`):

```
.venv\Scripts\python.exe grc/risk/scripts/verify_method_tables.py folder\with\the\pdfs
```

## STRIDE and SPOF (M10-02)
Fixed rules, no AI model (Q5). STRIDE follows Microsoft's "STRIDE per element"; which asset counts as which element is a team assumption in `config/stride.json`. Every asset that another asset needs is a **possible** SPOF, because the asset file does not say whether a standby exists. A person decides what becomes a risk.

## How the NIST-based level is found
1. A person chooses three levels and writes the reason.
2. Table G-5: likelihood of initiation or occurrence x likelihood of adverse impact = overall likelihood.
3. Table I-2: overall likelihood x impact = level of risk.

This is the scoring step only, not the full NIST process. NIST defines no numeric weights here, so none are shown. To compare our tables with the official PDF:

```
.venv\Scripts\python.exe grc/risk/scripts/verify_nist_tables.py path\to\nistspecialpublication800-30r1.pdf
```

## How a finding raises the risk (M10-03)
Our own rule (team assumption, in `config/evidence_rules.json`), not from the SRS or NIST:

1. The finding is linked to risks on the same asset with the same STRIDE category.
2. *Likelihood of adverse impact* becomes Very High, because the exploit was proven. The other two inputs stay.
3. The level is looked up again and saved as a new history row that names the finding.

That is the NIST rule. Every other method has the same idea on its own input, in the same file (Q14).

An identical repeat changes nothing. A risk already at its highest level stays there, and the finding is kept as evidence.

To try it: on the screens, add a risk on `web-portal-01` with stride `information_disclosure`, assess it, then run:

```
.venv\Scripts\python.exe -m grc.risk.scripts.send_sample_finding
```

Open the risk again to see the level before and now.

## How a containment lowers residual risk (M10-04)
Also our own rule (team assumption, same file):

1. The incident is linked to risks on the same asset that have a linked finding with the same MITRE ATT&CK ID.
2. If the containment status is `executed`, *likelihood of initiation or occurrence* goes down one level, for residual risk only. Several containments still count once.
3. Inherent risk never goes down, because the weakness is still there until it is patched.

If the status later changes to `failed`, or a linked finding with the same ATT&CK ID is detected after the containment, residual risk goes back up. A late older version of an incident is ignored when it lacks a time that we already have. Other late versions cannot be recognised without an `updated_at` from M01 (Q9). Depending on the tables, one step may not change the final level.

After the finding above, run:

```
.venv\Scripts\python.exe -m grc.risk.scripts.send_sample_incident
```

## How a patch lowers residual risk (M10-04)
Also our own rule (team assumption, approved by Member 5, Q15):

1. A CISO or admin records the retest of a finding: result, time and evidence, on the risk page or through the API.
2. A `verified` finding no longer raises **residual** risk. If every linked finding is patched, residual risk starts again from the levels a person chose. One open finding keeps it raised.
3. Inherent risk stays. If a later retest fails, or a new finding arrives, residual risk goes up again.

No amount is invented: the patch only removes what the finding added. The two sample findings describe the same weakness under two IDs, so each one needs its own retest.

## Recovery times (M12-01)
The rule comes from the SRS: **RTO + WRT <= MTD**. Equal is accepted, one minute more is refused. RPO is stored and shown, but never added. Assets start with the times in `fixtures/assets.json`; a saved BIA replaces them here and does not change that file.

## Treatments and CISO approval (M11-01, M11-03)
Every risk can be mitigated, transferred, avoided or accepted. An acceptance or a policy exception stays `PENDING_CISO_APPROVAL` until the CISO records a name and a reason. The decision is sealed (HMAC-SHA256), so a later change in the database is shown and the decision is no longer in force. It is **not a personal signature**: the CISO key belongs to a role and the name is typed.

The required fields, the end date and the states of the other three strategies are our own choice. Treatments do not change the risk level (Q13).

## Budget optimizer (M11-02)
The SRS asks for the highest risk reduction within a budget. It does not say how to measure risk reduction, so these rules are ours (`config/treatment_effects.json`, Q16):

1. A person adds a safeguard: its cost and the method inputs expected after it, with a reason. The method's own table gives the expected residual level.
2. Reduction is the number of levels that drop. One run uses one method, because levels of different methods cannot be compared.
3. Integer linear programming (PuLP with CBC) finds the most reduction within the budget, then the lowest cost, then the fewest safeguards. It respects `requires` and `excludes`, and looks up overlapping safeguards together, so nothing is counted twice.
4. Every plan is checked again with whole numbers, and the database refuses a cost above the budget.
5. Each safeguard gets a calculated reason for being chosen or not.

A run is advice: it changes no level and starts no treatment. Acceptance is never chosen by the optimizer; only the CISO can approve it. Limits: 20 active safeguards per method, 5 per risk, 50 risks and 45 seconds per run. A plan that is not proven best in that time is refused, not shown.

**From plan to treatments:** a person opens a run, types who is responsible and the due date, and presses **Start treatments**. Each risk that a chosen "mitigate" safeguard helps gets one planned treatment. The cost is written once, on the first risk. Nothing is created twice, and a plan is refused if its risks or safeguards changed since. Transfer and avoid need more facts (a third party, what stops), so they keep their own form. No risk level changes (Q13).

## Resilience (M12)
- **Plans:** `RTO + WRT <= MTD` stays the hard rule. The steps of a plan must also fit RTO and WRT, and the backup interval must fit RPO. A plan that breaks one is saved as `INVALID`. A missing test or document is advice only.
- **Sites:** minutes and cost of every option are typed by a person; NIST SP 800-34 gives words, not numbers.
- **SLAs:** typed promises are compared with the BIA. The wording is scanned with fixed English word lists (`config/sla_rules.json`, Q18). Not legal advice.
- **Breach clocks:** every deadline is in `config/breach_rules.json` with its article. A duty without a number in the law has no countdown. A person decides which law applies and sends the notice; this service only tracks it.
- **After-Action Reviews:** times, results and advice come from stored facts and `config/response_targets.json` (synthetic targets, Q4). A missing time is `NOT_AVAILABLE`.

Texts read on 2026-12-24: GDPR [Article 33](https://gdpr-info.eu/art-33-gdpr/) and [Article 34](https://gdpr-info.eu/art-34-gdpr/) (unofficial copy); Law 151/2020 Article 7 and its Executive Regulations Article 5 (official journal no. 244, 1 November 2025, read in English translation); [NIST SP 800-34 Rev. 1](https://doi.org/10.6028/NIST.SP.800-34r1).

## Test
```
.venv\Scripts\python.exe -m pytest grc/risk/tests -q
```

Each database test runs on SQLite **and** on a real temporary PostgreSQL.
The repository's automatic check runs only `tests/`, so it does **not** run these tests. Last results: `docs/TEST_REPORT.md`.

After changing an endpoint, update the saved API description:

```
.venv\Scripts\python.exe -m grc.risk.scripts.export_openapi
```
