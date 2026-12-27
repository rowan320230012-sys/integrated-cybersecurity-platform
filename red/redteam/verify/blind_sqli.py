"""
Blind SQL injection verification (M04-02): prove injection without seeing the data, by
BOOLEAN inference and TIME inference. Deterministic, statistical — not a guess.

BOOLEAN: send a payload that forces a TRUE condition and one that forces FALSE. If the
         two responses differ in a stable way (length / content / status) while a benign
         control pair does not, the parameter is injectable.

TIME:    send a payload that sleeps the DB (e.g. sqlite's heavy query / a test hook) and
         confirm the response is reliably slower than a baseline by a clear margin, across
         repeats (to rule out noise).
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass


@dataclass
class BooleanProbe:
    true_len: int
    false_len: int
    true_status: int
    false_status: int

    @property
    def differs(self) -> bool:
        return (abs(self.true_len - self.false_len) > 5) or (self.true_status != self.false_status)


def boolean_inference(true_resp, false_resp, control_true_resp, control_false_resp) -> tuple[bool, str]:
    """Return (proven, detail).

    `*_resp` objects need `.text` and `.status`. We require that the injected TRUE/FALSE
    pair differs, while the benign control pair does NOT (so the difference is caused by
    our injection, not by normal page variance).
    """
    inj = BooleanProbe(len(true_resp.text), len(false_resp.text),
                       true_resp.status, false_resp.status)
    ctl = BooleanProbe(len(control_true_resp.text), len(control_false_resp.text),
                       control_true_resp.status, control_false_resp.status)
    proven = inj.differs and not ctl.differs
    detail = (
        f"boolean inference: injected TRUE(len={inj.true_len},s={inj.true_status}) vs "
        f"FALSE(len={inj.false_len},s={inj.false_status}) differ={inj.differs}; "
        f"benign control differ={ctl.differs}"
    )
    return proven, detail


def time_inference(baseline_ms: list[float], delayed_ms: list[float],
                   min_delay_ms: float = 800.0) -> tuple[bool, str]:
    """Return (proven, detail). Proven if the delayed samples are reliably slower than
    baseline by at least `min_delay_ms` (median gap), with the slowest baseline still
    below the fastest delayed (clean separation)."""
    if not baseline_ms or not delayed_ms:
        return False, "insufficient samples"
    base_med = statistics.median(baseline_ms)
    del_med = statistics.median(delayed_ms)
    gap = del_med - base_med
    clean_separation = max(baseline_ms) < min(delayed_ms)
    proven = gap >= min_delay_ms and clean_separation
    detail = (
        f"time inference: baseline median {base_med:.0f}ms, delayed median {del_med:.0f}ms, "
        f"gap {gap:.0f}ms (threshold {min_delay_ms:.0f}ms), clean_separation={clean_separation}"
    )
    return proven, detail
