"""
Exercise tagging — Red's half of M01-03 (API-02).

This mirrors the shared `shared/tagging.py` contract documented in the M01 handoff so
our standalone traffic is already correlation-ready for Blue. When integration starts,
this module is swapped for an import of the real `shared/tagging.py` (do not modify the
shared file). Keeping our own copy here means our part builds and tests with no network.

Blue uses extract_tags()/strip_tags() on their side; crucially they STRIP these headers
before any detection rule or ML feature runs (DEP-02, the "no-cheating rule"), so the
tag is only ground truth for scoring, never a detection shortcut.

Stages (fixed vocabulary): recon, initial_access, exploitation, post_exploitation.
"""

from __future__ import annotations

VALID_STAGES = ("recon", "initial_access", "exploitation", "post_exploitation")

RUN_ID_HEADER = "X-Exercise-Run-ID"
STAGE_HEADER = "X-Attack-Stage"


def tag_headers(run_id: str, stage: str) -> dict[str, str]:
    """Return the headers that tag a request as belonging to this exercise run+stage."""
    if stage not in VALID_STAGES:
        raise ValueError(f"unknown attack stage {stage!r}; expected one of {VALID_STAGES}")
    return {RUN_ID_HEADER: str(run_id), STAGE_HEADER: stage}


def extract_tags(headers: dict[str, str]) -> dict[str, str | None]:
    """Blue-side helper (provided for symmetry / tests)."""
    return {
        "exercise_run_id": headers.get(RUN_ID_HEADER),
        "attack_stage": headers.get(STAGE_HEADER),
    }
