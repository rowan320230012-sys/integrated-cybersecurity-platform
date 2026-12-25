# Test report

Run on 2026-12-25 on one Windows 10 laptop with Python 3.14.11. Stages 0 to 8, stage 9 except the demo laptop, and the link to the compliance part.

| Tests | Passed | Failed |
|---|---|---|
| Ours, no database or SQLite | 647 | 0 |
| Ours, real PostgreSQL 16 | 392 | 0 |
| React interface (Vitest) | 13 | 0 |
| Member 1's tests, unchanged | 20 | 0 |
| The compliance part's tests | 129 | 0 |

Two more are skipped on purpose: the lost and frozen database tests need PostgreSQL, so they do not run on SQLite.

NIST tables compared with the official PDF by `scripts/verify_nist_tables.py`: 55 entries, 0 different.
The other methods, by `scripts/verify_method_tables.py`: 494 entries, 0 different (CRAMM 150, OCTAVE Allegro 20, MEHARI 308, EBIOS RM 16). CRAMM was compared with the paper, not with an official manual. The MEHARI, EBIOS and OCTAVE scale descriptions were read by hand.

| Requirement | Test file |
|---|---|
| M10-01, NIST part | `test_nist.py`, `test_assessments_api.py` |
| M10-01, other methods | `test_methods.py`, `test_methods_api.py` |
| M10-02 | `test_threat_model.py`, `test_methods_api.py` |
| M10-04, patching | `test_patches_api.py` |
| M10-03 | `test_findings_api.py` |
| M10-04, containment part | `test_incidents_api.py` |
| M11-01, M11-03 | `test_treatments.py` |
| M11-02 | `test_optimizer.py` (brute force, no database), `test_optimizer_api.py` |
| M12-01 | `test_bia.py` |
| M12-02, M12-03, M12-04 | `test_resilience.py` (calculations with a fixed clock), `test_resilience_api.py` |
| Risk register, roles, audit log | `test_risks_api.py` |
| Screens and sign-in | `test_pages.py` (older pages), `test_frontend.py` (cookie, roles, serving), `frontend/src/*.test.tsx` (forms, tables, states) |
| Migrations | `test_migrations.py` |
| Shared sample files | `test_fixtures.py` |
| Both parts at one address | `test_one_platform.py`: runs the real compliance app behind ours; every page, saving, foreign forms, one update button, the other part off |
| Link to M08 and M09 | `test_compliance_link.py`: the other part off, slow, wrong or changed; one test runs the real compliance code |
| Dashboard, demo story, our file for M08 and M09 | `test_dashboard.py` |
| Timeline of one risk | `test_timeline.py` |
| Gate 3, chaos | `test_chaos.py`, which also runs `scripts/chaos.py` (16 checks) |

Both parts were also started together with temporary databases: risk read the live file, and a risk showed control CTL-11, its state and its clauses in the browser. With the demo story, the compliance part then read our file: its trace of CTL-11 ended in our risk, and after a verified patch CTL-11 was no longer drifted on either side.

## React screens in the browser
Tried on 2026-12-25 on a throwaway copy with synthetic data, at 1360 and 375 pixels wide, driving the real forms with a script in the page: add and assess a risk, plan, start and complete a treatment, request and sign an acceptance, add a safeguard, optimize and start a plan, BIA with a broken and a correct rule, recovery plan, business service, alternate site, vendor with pasted and uploaded SLA and downtime, breach case with a late notice, CSIRT, patch retest, report signed after the incident was resolved. Wrong key, admin role and a stopped server were tried too.

Found and fixed: with the server stopped, a page not opened before left the window empty. It now shows a message.

On the Docker copy with PostgreSQL only reading was tried: 28 addresses answered 200, and the database dump was the same before and after the update.

## Docker on the laptop
Run on 2026-12-25 with Docker Desktop (engine 29.10.2, WSL 2) on the same laptop. All data synthetic. Checked by hand with short scripts, not by pytest:
- `docker compose up -d --build --wait grc-risk grc-compliance`: the images built and all three services became healthy. PostgreSQL was at migration 0010.
- Risk read the compliance file, and compliance read our file, each over `grc-link-net`.
- The trace of CTL-11 ended in our risk. After a verified patch CTL-11 went from drifted to implemented on both sides.
- `GRC_COMPLIANCE_KEY` opened the hand-over file (200) but not the risks or the dashboard (401). Without a key: 401.
- The data was still there after a restart of the containers.
- With compliance stopped, risk answered 502 for the refresh and kept working with its last copy.
- With PostgreSQL stopped, `/health` answered 503, and 200 again after it came back.
- 150 pages of the risk screens and all 10 compliance screens answered 200.

GitHub's check also builds the images and starts every service on Linux.

## Bugs found by review and fixed
The CBC solver with the option `threads=1` sometimes never ended on Windows and ignored its time limit. Found by timing large cases. The option is gone, limits were set from measurements, and `test_largest_allowed_size_ends_in_time` covers it.

With a database from before the newest migration, `/health` said `ok` and a finding failed with a 500. Now both answer 503 with the command to run, and the start-up log says it too. Covered by `test_an_old_database_is_reported_and_not_a_500`.

A finding with a NUL character in its text made every later incident on that asset fail on PostgreSQL. SQLite did not show it. Now covered by `test_nul_character_in_a_finding_does_not_block_incidents`.

## Not tested
- The React screens in other browsers, with a screen reader, or by a script that repeats the browser steps. GitHub builds them but does not run their tests.
- Our pytest tests and `scripts/chaos.py` inside the containers. They ran on Windows; in Docker only the checks above were done.
- Messages from the live M01 server: that link has not started. Only the sample files and changed copies of them were used.
- GitHub's automatic check runs only the root `tests/` folder, so it does not run our tests.
- The law texts by a lawyer. The deadlines were read in the texts linked in `README.md`, some of them unofficial copies.
- The SLA scan on real contracts. Only synthetic samples were used.
- Load and performance, except the largest optimizer run: 20 safeguards with 60 risks took 17 seconds here, while other tests were running. The limit is 50 risks.

To repeat: `.venv\Scripts\python.exe -m pytest grc/risk/tests -q` from the repository root. Update the numbers above after each stage.
