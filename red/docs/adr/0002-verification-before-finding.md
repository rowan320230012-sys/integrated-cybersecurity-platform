# ADR 0002 — A candidate becomes a finding only if code proves it

**Status:** accepted · **Context:** M04-02 / M04-03 (P0), SRS §4C "Verification &
Anti-Hallucination".

## Decision
Attack modules emit **Candidates** (hypotheses). A Candidate becomes an exported **Finding**
**iff** its `VerificationResult.proven` is `True` AND the `Finding` model (which enforces
`verified=True` + non-empty `verification_method` + non-empty `poc`) accepts it. The
`AntiHallucinationGate` is the only path to a finding and **logs every rejection**.

## Why
LLMs hallucinate vulnerabilities and misread benign errors. The rubric rewards **0 %
unverified findings**. Proof is per-vulnerability and deterministic:
* **XSS** — real DOM execution via a headless-browser beacon (Playwright); offline fallback
  confirms the exact payload is reflected **verbatim/unescaped** into an executable sink.
* **Blind SSRF** — an out-of-band listener records the server's callback (`verify/oob_listener.py`).
* **Blind SQLi** — boolean inference (injected TRUE/FALSE differ while a benign control pair
  does not) and time inference (median delay with clean separation).
* **IDOR/privesc/business-logic** — compare authorised vs unauthorised outcomes.
* **Prompt injection** — differential test (benign reply clean, injected reply leaks).

## Consequences
The rejection log is itself demo evidence ("the engine threw these guesses away"). A
candidate that claims proven but fails model validation is also rejected (fail-closed).
Tested in `tests/test_gate_and_models.py`, `tests/test_verify_units.py`, `tests/test_end_to_end.py`.
