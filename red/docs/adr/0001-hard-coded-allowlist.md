# ADR 0001 — The target allowlist is hard-coded, checked post-resolution, fail-closed

**Status:** accepted · **Context:** M04-01 (P0), SRS CNC 418 §6.

## Decision
The allowed targets live as **constants in `redteam/safety/allowlist.py`** (loopback +
`10.10.0.0/16`). No environment variable, CLI flag, or config file can widen them. Every
request resolves the host and checks **all** resolved IPs **before** the socket opens; an
unresolvable host or any IP outside the ranges is **blocked** (fail-closed).

## Why
* A guardrail that untrusted input can loosen is not a guardrail. Making the list a
  reviewed code constant means widening scope requires a code change + review.
* Checking the **resolved IP**, not the hostname text, defeats DNS-rebinding (a name that
  resolves to a public IP). Checking **before connect** means a blocked target never
  receives a single packet.
* Fail-closed: when in doubt, block. The cost of a false block (a lab target we must add to
  the list) is trivial; the cost of a false allow (hitting university/public infra) is
  project failure and disciplinary action.

## Consequences
Lab targets must live on loopback or `10.10.0.0/16` (the compose file assigns those IPs).
Tested in `tests/test_allowlist.py` (external blocked, lab allowed, DNS-rebinding blocked).
