# ADR 0003 — The LLM plans and explains; code decides and proves

**Status:** accepted · **Context:** OQ-01, OQ-02, SRS A-03.

## Decision
The agent "brain" (`redteam/agent/llm.py`) is pluggable. Default = a **deterministic
rule-based planner**. The brain only (1) ranks which attack vectors to try per asset type,
(2) compresses long HTTP responses to fit a context window, (3) writes explanations of
proven findings. It never determines whether a vulnerability exists.

## Why
* **A-03** forbids the LLM being the authority on exploitation, risk math, or approvals.
* Deterministic default = no API key, no network, reproducible, offline-testable, and easy
  to defend in an oral exam — while leaving a real model one subclass away.
* **OQ-02** (don't blow the context window on a 5-step chain): `DeterministicBrain.summarize`
  keeps the response head, any signal lines (errors/tokens/secrets), and the tail.

## Consequences
Switching to Ollama/an API means implementing `Brain` and reading the key from
`os.environ[...]` (never hard-coded, never logged). The attack and verification code is
unchanged, so the security guarantees do not depend on the model.
