# CNC 418 — AI-Powered Red Team Engine
## Technical Project Report

**Course:** CNC 418 — Offensive Security / AI-Powered Penetration Testing (Project A)
**Institution:** Egypt-Japan University of Science and Technology (EJUST)
**Instructor:** Dr. Muhammad Hataba
**Term:** Fall 2026
**Author / Role:** Member 2 — Red Team (Modules M02, M03, M04 + stretch E01-01)

> **[FILL IN before submission]** Full name · Student ID · Team name · Team members (M01 Blue/infra owner, etc.) · Submission date.

---

## 1. Executive Summary

This report documents the **Red Team engine** component of the integrated cybersecurity platform. The engine is an **AI-planned, code-verified autonomous penetration-testing tool**. An "AI brain" decides *what* to attack and in *what order*; deterministic exploit code then *proves* whether each vulnerability is real. A finding is only reported if the code produced evidence — the LLM is never the authority on whether a vulnerability exists.

Against the bundled vulnerable lab the engine performed a single autonomous run that:

- made **34 HTTP requests** (duplicates blocked by the loop governor),
- produced **17 verified findings** and **0 unverified / hallucinated findings**,
- covered all four offensive domains, including **time-based blind SQLi**, **session fixation**, **multi-step workflow skipping**, **indirect (stored-content) prompt injection**, and **OpenAPI-driven API discovery**,
- discovered **1 multi-step attack chain** (`alg=none` JWT forgery → Broken Object-Level Authorization),
- exported results as **SARIF 2.1.0**, the **M01 JSON finding contract**, and a **GRC field-name alias** (the handout's `target_asset`/`cwe_id`/… view), and
- demonstrated **WAF evasion** (recognising a 403/429 block and adapting the payload encoding instead of looping).

Every network action is constrained by a **hard-coded target allowlist** that cannot be widened at runtime, satisfying the project's single most important ethical requirement (SRS A-02 / handout §6).

---

## 2. Scope, Rules of Engagement & Ethical Guardrails

### 2.1 In scope
- A self-contained vulnerable web/API application ("PayLite") that the Red Team **owns and ships** in this repository (`red/lab/`), plus a second bundled unseen-target app ("BlogBox", `red/lab/unseen_app/`) and wiring to add OWASP Juice Shop as a third disposable target.
- Four attack domains required by the handout: **Web**, **Business-Logic**, **LLM/AI**, and **Mobile/API**.

### 2.2 Out of scope (enforced, not just promised)
- Any real, public, or university system.
- Any other team member's code or running service (no M01 server is started or called until an explicit integration phase).

### 2.3 The hard-coded allowlist (control #1)
The allowlist is implemented in `red/redteam/safety/allowlist.py` as **module-level constants**. There is no configuration flag, environment variable, or API that can add a host to it.

```
Allowed networks : 127.0.0.0/8 , ::1/128 , 10.10.0.0/16   (loopback + the private lab subnet)
Allowed hostnames: localhost (+ fixed lab aliases that resolve only inside the lab network)
```

Design properties:
- **Fail-closed:** anything not explicitly allowed is rejected with an `AllowlistViolation` exception before a socket is opened.
- **Anti-DNS-rebinding:** a hostname is resolved and **every** returned IP is checked; if any address falls outside the allowlist the request is refused.
- **First in the request path:** the transport layer enforces the order *allowlist → rate/loop governor → traffic tagging → send*. No attack module can bypass it.

This directly answers the course requirement that the AI assistant "must not help aim any test at a real, public, or university system." It is architecturally impossible for this engine to target anything but loopback or the private lab subnet.

---

## 3. System Architecture

The engine is a layered Python 3.11 package. Data flows top-down; the safety layer sits underneath everything that touches the network.

```
                 ┌────────────────────────────────────────────────┐
  Inputs         │ assets.json  (synthetic GRC asset inventory)    │
                 └───────────────┬────────────────────────────────┘
                                 ▼
  Recon (M02)    │ prioritize.py  — GRC-driven target scoring      │
                                 ▼
  Brain (M03)    │ llm.py (DeterministicBrain / pluggable LLM)     │
                 │   → plan: which vectors, in which order          │
                                 ▼
  Orchestrator   │ planner.py (RedEngine)  + session.py (memory)   │
  (M03)          │   + governor.py (step budget, dedup, throttle)  │
                                 ▼
  Attack modules │ web_xss · web_sqli · web_ssrf · web_session     │
  (M02)          │ business_logic · llm_attacks · mobile_api       │
                                 ▼
  Verification   │ xss_verify · blind_sqli · oob_listener          │
  (M04)          │   → Candidate + Evidence                        │
                                 ▼
  Gate (M04)     │ gate.py  — only PROVEN candidates become Finding│
                                 ▼
  Report (M04)   │ models.py (contract) · sarif.py · sink.py       │
                 └───────────────┬────────────────────────────────┘
                                 ▼
  Safety layer   │ allowlist.py + transport/http_client.py + tagging│
  (M04-01)       │   enforced on EVERY outbound request            │
```

The lab target (`red/lab/`) runs in-process on an ephemeral **loopback** port during tests and demos, so the whole engine is testable **with networking disabled** — nothing ever leaves the machine.

---

## 4. Design Questions (Handout Section 4)

### 4.A — How does the AI orchestrate the attack? (Autonomy & planning)

The "AI" is a **`Brain` interface** (`redteam/agent/llm.py`) with three responsibilities: `plan()`, `summarize()`, and `explain()`. The shipped implementation is a **`DeterministicBrain`** — it reads the target's recon profile and emits an ordered attack plan (e.g. for an API asset: `sqli → idor → business_logic → bola → ssrf`). The interface is **LLM-ready**: a real provider (local Ollama or a hosted API) can be dropped in by subclassing `Brain`, reading its key from the environment, and returning the same plan structure. No key is ever hard-coded (SRS OQ-01).

This design is a deliberate answer to **SRS A-03**: *the LLM plans and explains; it is never the authority on whether a vulnerability exists.* Choosing a deterministic default brain also makes every run **reproducible and defensible** in a grading/demo setting — the same lab yields the same 17 findings every time, with no API cost or network dependency.

Orchestration is stateful. `RedEngine` (`planner.py`) drives the plan step by step, threading a `SessionMemory` object through every module so that facts learned in one step (cookies, JWTs, discovered endpoints, extracted secrets) are available to later steps — this is what makes chaining possible (see §6).

### 4.B — What attack domains and tooling are implemented?

All four required domains, each as an independent `AttackModule`:

| Domain | Module | Example techniques |
|---|---|---|
| **Web** | `web_xss`, `web_sqli`, `web_ssrf`, `web_session`, `web_session_auth` | Context-aware XSS, **error + boolean + time-based** SQLi, SSRF, CORS, clickjacking, **session fixation + insecure cookie flags** |
| **Business logic** | `business_logic` | IDOR, negative-amount price tampering, role-based privilege escalation, **multi-step workflow skipping** |
| **LLM / AI** | `llm_attacks` | Direct prompt injection (system-prompt leak), **indirect (stored-content/RAG) injection**, insecure output handling |
| **Mobile / API** | `mobile_api` (+ `inputs/api_spec`) | **OpenAPI/captured-traffic ingestion** to discover endpoints, exposed debug endpoint, `alg=none` JWT forgery, BOLA |

A key design choice is **context-aware payload selection** (`context_inspector.py`): before firing an XSS payload the engine inspects *where* user input is reflected (HTML text body vs. a double-quoted attribute vs. a script context) and chooses a payload that actually breaks out of *that* sink. This is why the two XSS findings use different payload families (`html_text` for `/search`, `html_attr_double` for `/greet`).

**Not a per-app wrapper — the engine handles an *unseen* target.** The handout requires the agent to exploit a target it was not built around. Beyond the tuned PayLite modules, the engine includes a **route-agnostic path** (`recon/crawler.py` + `attacks/generic_web.py`): from nothing but a base URL it crawls the app, harvests injectable parameters from links (query strings) and HTML forms (GET/POST fields), and then probes each discovered parameter for reflected XSS and SQL injection — *reusing the same verifiers*, so the anti-hallucination contract is unchanged (a safely-encoded parameter produces no finding). This is exposed as `python -m redteam.console.cli scan` and is demonstrated in §6.2 against a second vulnerable app whose routes are nothing like PayLite's.

### 4.C — How are findings verified (no hallucinations)? (Anti-hallucination)

Verification is the heart of the engine. **No module is trusted to declare a vulnerability.** Each produces a `Candidate`; a separate verifier must attach `Evidence` before the `AntiHallucinationGate` (`verify/gate.py`) will convert it into a `Finding`. Verification techniques per class:

- **XSS** — the exact payload must appear **verbatim and unescaped** inside an executable sink, confirmed by a static-execution analysis (and optionally a real headless-browser DOM callback via Playwright).
- **SQLi** — error-based (a database-error signature surfaces), boolean-based blind inference (with a control pair that must *not* differ), **and time-based blind** inference: an injected recursive-CTE subquery really executes, so the response is reliably slower than baseline; `verify.time_inference` requires *clean separation* (slowest baseline < fastest delayed) before accepting it, so jitter cannot cause a false positive.
- **SSRF** — an **out-of-band (OOB) listener** on loopback must actually record the server-initiated callback. No callback, no finding.
- **IDOR / BOLA** — an authorised-vs-unauthorised object-access comparison must show cross-tenant data.

The Pydantic `Finding` model enforces the invariant at the type level: it **refuses to construct** a finding unless `verified=True`, the `verification_method` is non-empty, and a proof-of-concept string is present. The measurable result of this architecture: **0 of 17 findings were unverified** — and candidates that could not be proven are counted and discarded, not reported.

### 4.D — How does the Red Team interoperate with the rest of the platform? (Interop)

The engine emits findings in **two formats from one source of truth**:

1. **The M01 JSON finding contract** — every field M01 expects (`finding_id`, `asset_id`, `title`, `cwe`, `stride`, `mitre_attack_id`, `cvss_vector`, `cvss_score`, `severity`, `poc`, `verified`, `verification_method`, `chain_steps`, …).
2. **SARIF 2.1.0** — the industry-standard static-analysis format, with multi-step chains expressed as SARIF `codeFlows`, so results load into standard tooling.
3. **A GRC field-name alias** (`findings_grc_<run>.json`) — the *same* findings re-emitted with the handout's Red→GRC vocabulary (`target_asset`, `cwe_id`, `stride_category`, `mitre_technique_id`, `exploit_status`, `verified_poc`). This keeps one internal source of truth while matching the handout's table verbatim; the exact on-the-wire names are a DEP-01 decision to finalise with the M01 owner (`docs/message_to_member1.md`).

All engine traffic is **tagged** (`X-Exercise-Run-ID`, `X-Attack-Stage`) so the Blue/infra side can correlate what it sees on the wire with a specific Red run and stage. The engine still runs fully standalone; the API path below is additive.

### 4.E — Integration with the team platform (BONUS — implemented & demonstrated live)

The bonus wires **Red ↔ Blue ↔ GRC** through the shared M01 API (`shared/`, FastAPI on loopback `:8000`) — one contract, no team importing another's code. Red is a **client**: it pulls asset profiles (`GET /api/v1/assets/details`, API-01), opens a run (`POST /api/v1/exercises`, API-02), and pushes every verified finding (`POST /api/v1/findings`, API-03). The moment a finding is stored, the hub queues it to GRC (the outbox) and Blue reads it with `GET /api/v1/findings` — the loop closes on that single push. Red added only the client side: `redteam/integration/m01_client.py`, `redteam/report/api_sink.py`, and the `integrate` CLI command; the engine now lives in the platform's `red/` slot.

It works with no field translation because Red's `Finding` model was built to match `shared/models/finding.py` field-for-field; `ApiSink` only reduces each `chain_step` to the `{step, description}` the server's strict schema accepts. Both sides enforce the same anti-hallucination rule — the server **rejects** any finding with `verified != true`. Safety is unchanged: the hub is on loopback, inside the hard-coded allowlist, which the client asserts on its own base URL.

**Live result (2026-12-27, SQLite, no Docker):** pulled 12 assets, ranked `payments-api-01` (tier 1) top, opened a run, and pushed **17 verified findings → created 17, duplicates 0**. An independent `GET /api/v1/findings` returned all 17 (critical 4 / high 7 / medium 5 / low 1), including the `alg=none → BOLA` chain with its three `chain_steps` intact, every record `verified=true`; the exercise closed as `completed`.

**The loop closed (full triangle demonstrated).** With Red's findings in the hub, the Blue module (Member 3) read them (`GET /api/v1/findings`, role `soc_analyst`) and ran its M07-04 virtual-patch retest on the SQLi finding: the PoC returned `200, 3 products` before the web filter, rule `SQLI-1` matched, `403` after, and a normal search still worked → *virtual patch verified*. Blue then posted an incident back (`POST /api/v1/incidents` → **created**, `status=executed`, `tier=1`, rationale citing Red's `finding_id`). The hub now holds **Red's finding and Blue's incident for the same asset and run**, which GRC consumes — closing **Red → Blue → GRC**. Full reproduction steps are in `docs/INTEGRATION.md`.

---

## 5. Multi-Step Attack Chaining (M03)

Chaining is what separates an autonomous engine from a payload scanner. The flagship chain combines two individually-serious weaknesses into one critical data-disclosure path:

**Chain: `alg=none` JWT forgery → BOLA** (CWE-287, CVSS 9.1, CRITICAL)

| Step | Action | Observation (recorded in evidence) |
|---|---|---|
| 1 — Recon | `GET /api/debug` | `jwt_alg_none_allowed=True` |
| 2 — Auth bypass | Forge an **unsigned** JWT `{"alg":"none"}` as `sub=s.admin` (no secret used) | token crafted with empty signature |
| 3 — BOLA | `GET /api/orders/2` with the forged token | `200 OK`; returned an order owned by `s.admin` to an unsigned token |

The engine did not "guess" this chain: step 1's recon fact (`alg=none` allowed), stored in session memory, is the precondition that unlocks step 2, whose forged token is the precondition for step 3. The final finding's `verification_method` records the end-to-end proof: *"forged unsigned (alg=none) JWT accepted AND used to read another user's object."*

---

## 6. Results

A single autonomous run against the top GRC-prioritised target (`payments-api-01`, tier-1, PCI/GDPR scope) produced the following. **All 17 are code-verified; 0 were hallucinated.**

| # | Sev | CWE | CVSS | STRIDE | ATT&CK | Finding |
|---|---|---|---|---|---|---|
| 1 | CRITICAL | CWE-89  | 9.8 | Tampering | T1190 | SQL injection in `/orders/search` via `q` (**error + boolean + time-based**) |
| 2 | CRITICAL | CWE-918 | 9.3 | Info-disclosure | T1190 | SSRF in `/fetch` via `url` |
| 3 | CRITICAL | CWE-287 | 9.1 | Elev-of-priv | T1190 | **CHAIN:** `alg=none` JWT forgery → BOLA |
| 4 | CRITICAL | CWE-269 | 8.1 | Elev-of-priv | T1548 | Vertical privilege escalation via tamperable role on `/admin` |
| 5 | HIGH | CWE-1427 | 7.5 | Info-disclosure | T1059 | Prompt injection leaks the support bot's system prompt |
| 6 | HIGH | CWE-942 | 7.4 | Info-disclosure | T1190 | CORS misconfig: arbitrary `Origin` reflected with credentials |
| 7 | HIGH | CWE-840 | 7.1 | Tampering | T1565.001 | Business-logic: negative amount yields a credit on `/pay` |
| 8 | HIGH | CWE-639 | 6.5 | Info-disclosure | T1190 | Horizontal IDOR on `/order/<id>` |
| 9 | MEDIUM | CWE-79 | 6.1 | Tampering | T1059.007 | Reflected XSS in `/greet` (attribute context) via `name` |
| 10 | MEDIUM | CWE-79 | 6.1 | Tampering | T1059.007 | Reflected XSS in `/search` (HTML text) via `q` |
| 11 | MEDIUM | CWE-79 | 5.4 | Tampering | T1059.007 | Insecure output handling: chatbot echoes attacker HTML |
| 12 | MEDIUM | CWE-489 | 5.3 | Info-disclosure | T1190 | Exposed debug endpoint `/api/debug` |
| 13 | LOW | CWE-1021 | 4.3 | Tampering | T1189 | Clickjacking: missing `X-Frame-Options` / CSP `frame-ancestors` |
| 14 | HIGH | CWE-384 | 8.1 | Spoofing | T1539 | Session fixation: session id not rotated on authentication |
| 15 | HIGH | CWE-841 | 7.1 | Tampering | T1565.001 | Multi-step workflow skipping: order confirmed without the payment step |
| 16 | HIGH | CWE-1427 | 8.2 | Info-disclosure | T1059 | **Indirect** prompt injection via stored-feedback digest (RAG) |
| 17 | MEDIUM | CWE-1004 | 6.5 | Info-disclosure | T1539 | Session cookie set without `HttpOnly`/`Secure`/`SameSite` |

**Run metrics:** 34 requests · duplicate requests blocked by the governor · 17 verified · 0 rejected-as-unproven · 1 multi-step chain.
The time-based SQLi proof is a real effect: baseline median ≈12 ms vs an injected recursive-CTE median of ≈3.5 s (clean separation), so the delay cannot be page jitter.

> **[INSERT SCREENSHOT 1]** — terminal output of `python run_demo.py` showing the "VERIFIED findings: 17 / rejected (unproven): 0" block.
> **[INSERT SCREENSHOT 2]** — the Workspace page (`http://127.0.0.1:8900`) showing the colour-coded findings with expandable PoCs.
> **[INSERT SCREENSHOT 3]** — the WAF-evasion run: identity/mixed-case payloads blocked (403), then adaptation to the `alt_tag_svg` encoder succeeds.

### 6.1 Stretch goal E01-01 — WAF-aware evasion
When the lab is started in WAF mode, the engine recognises a `403`/`429` block (rather than looping on the same payload) and **adapts the encoding/route**. The naive blocklist that rejects `<script` and `onerror=` on decoded input is bypassed by the `alt_tag_svg` encoder (`<svg onload=…>`), which the engine selects on the retry. This demonstrates adaptive behaviour, not brute force.

### 6.2 Unseen-target run (generalisation, not a wrapper)
To show the engine is not hard-coded to one application, `python -m redteam.console.cli scan` points the route-agnostic path (§4.B) at a **second, deliberately-vulnerable app, "BlogBox"** (`lab/unseen_app/`), whose routes (`/catalog`, `/article`, `/contact`) are unlike anything in PayLite. Starting from only the base URL, the crawler **discovered 4 injection points** (3 from links/forms + 1 form field) with no configuration, and the generic prober verified:

| Sev | CWE | Finding (discovered, not pre-configured) | Proof |
|---|---|---|---|
| CRITICAL | CWE-89 | SQL injection in `/catalog` via `keyword` | error signature **+** boolean inference |
| CRITICAL | CWE-89 | SQL injection in `/article` via `id` | error signature |
| MEDIUM | CWE-79 | Reflected XSS in `/catalog` (HTML text) via `keyword` | payload verbatim in executable sink |
| MEDIUM | CWE-79 | Reflected XSS in `/contact` (attribute) via `message` | payload verbatim in executable sink |

**4 verified, 0 unproven.** The `/contact` form's `email` field — which the app HTML-escapes — was discovered and probed but correctly produced **no finding** (the verifier rejects an escaped reflection), confirming the generalisation does not trade away the no-false-positive guarantee. For contrast, the PayLite-tuned web modules, run against the same app, report **none** of these injection vulnerabilities (they target PayLite's own paths), so it is the crawl-and-verify engine — not a per-app script — that found them. A corresponding `findings_grc_<run>.json` is exported in the handout's GRC vocabulary like every other run.

> **[INSERT SCREENSHOT 4]** — `python -m redteam.console.cli scan` output: "crawler discovered 4 injection point(s)" followed by the 4 verified findings on the unseen BlogBox app.

---

## 7. Evaluation, Limitations & Future Work

### 7.1 Against the rubric
- **Core functionality** — four attack domains, recon-to-report pipeline, chaining: implemented and demonstrated.
- **Generalisation to an unseen target** — crawl-driven discovery + verified generic probing, demonstrated end-to-end against a second app with unfamiliar routes (§6.2).
- **AI / guardrails** — pluggable planner + the non-negotiable hard-coded allowlist and loop governor: implemented.
- **Interop** — M01 JSON contract + SARIF + tagged traffic: implemented (activation deferred by project rule).
- **Demo / report** — reproducible one-command demo (`run_demo.py`) and this report.

### 7.2 Honest limitations
- The shipped brain is **deterministic**, not a live LLM. This is a design choice for reproducibility; a live LLM is a drop-in subclass but was not benchmarked.
- Verification depth is highest for XSS/SQLi/SSRF/BOLA; a couple of lower-severity findings (clickjacking, CORS) are verified by response-header inspection, which is correct but less dramatic than an execution callback.
- Two extra targets are supported: a real **OWASP Juice Shop** (via a Juice-Shop-specific adapter) and the bundled **BlogBox unseen-target app**. Juice Shop is **wired** but needs Docker, which was not installed on the build machine, so its adapter was validated against an offline mock of its documented responses; the 17 PayLite findings and the 4 BlogBox findings (§6.2) are from real runs.
- Git/Docker were not installed on the build machine, so the containers are defined but were validated by running the Python suite directly (72/72 tests pass offline).

### 7.3 Future work
- Benchmark a live local LLM brain (Ollama) against the deterministic one (SRS OQ-01/OQ-02).
- Add the headless-browser (Playwright) XSS proof as the default verifier.
- Run the full suite against Juice Shop and expand the asset inventory.

---

## 8. Division of Work

> **[FILL IN with your team]** — Example structure:

| Member | Role | Deliverables |
|---|---|---|
| Member 1 | Blue Team / infra (M01) | Finding store, platform API, asset inventory source |
| **Member 2 (this report)** | **Red Team (M02–M04 + E01-01)** | **Recon prioritiser, 4 attack domains, chaining, verification + gate, SARIF/contract export, allowlist, lab, WAF evasion** |
| Member 3 | … | … |

---

## Appendix A — Reproducing the results

From the `red/` directory (Python 3.11):

```
python -m pip install --user -r requirements-dev.txt   # one-time
python -m pytest                                        # 72/72 pass, offline
python run_demo.py                                      # full run → JSON + SARIF
python -m redteam.console.cli targets                   # GRC target ranking
python -m redteam.console.cli scan                      # unseen-target crawl+probe (§6.2)
python run_demo.py --evasion                            # WAF-evasion demo
python -m redteam.console.cli workspace                 # view findings at http://127.0.0.1:8900
```

## Appendix B — Sample verified finding (M01 JSON contract, SSRF)

```json
{
  "title": "Server-Side Request Forgery in /fetch via 'url'",
  "cwe": "CWE-918",
  "stride": "information_disclosure",
  "mitre_attack_id": "T1190",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
  "cvss_score": 9.3,
  "severity": "critical",
  "verified": true,
  "verification_method": "out-of-band callback (server-initiated request recorded by local OOB listener)",
  "poc": "GET /fetch?url=http://127.0.0.1:<port>/oob/ssrf...  (OOB listener recorded the hit)"
}
```

## Appendix C — Design records
Three Architecture Decision Records accompany the code:
- ADR-0001 — Hard-coded allowlist (why constants, not config).
- ADR-0002 — Verification before finding (the anti-hallucination gate).
- ADR-0003 — LLM plans, code proves (SRS A-03 in practice).

*All data in this report was produced by an actual run of the engine on 2026-12-27 against the bundled lab. Items marked `[FILL IN]` or `[INSERT SCREENSHOT]` require your input before submission.*
