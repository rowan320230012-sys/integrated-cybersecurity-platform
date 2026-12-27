"""
ApiSink — pushes verified findings to the shared platform (POST /api/v1/findings), the
integration-time counterpart of FileSink. ONE source of truth (the `Finding` model) feeds
both the local files and the API, so standalone output is already contract-valid.

It shapes each finding to the server contract (shared/models/finding.py), which forbids
unknown fields and whose ChainStep accepts only {step, description}. The richer local
chain_steps also carry request/observation evidence, so they are reduced to the two fields
the contract accepts; every other field already matches the contract one-to-one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding


@dataclass
class PushResult:
    created: int = 0
    duplicates: int = 0
    rejected: list[tuple[str, str]] = field(default_factory=list)   # (title, reason)


def finding_to_contract(f: Finding, exercise_run_id: str | None) -> dict:
    """Shape one verified Finding into the exact POST /api/v1/findings body."""
    d = f.model_dump(mode="json")
    d["exercise_run_id"] = exercise_run_id
    # the shared ChainStep forbids extra keys (no request/observation)
    d["chain_steps"] = [{"step": s["step"], "description": s["description"]}
                        for s in d.get("chain_steps", [])]
    return d


def _reason(resp) -> str:
    try:
        body = resp.json()
        return body.get("code") or body.get("detail") or resp.text[:120]
    except Exception:
        return resp.text[:120]


class ApiSink:
    """Emits findings to the M01 hub instead of (or as well as) to disk."""

    def __init__(self, client):
        self.client = client

    def emit(self, findings: list[Finding], exercise_run_id: str | None) -> PushResult:
        out = PushResult()
        for f in findings:
            body = finding_to_contract(f, exercise_run_id)
            resp = self.client.post_finding(body)
            if resp.status_code == 201:
                out.created += 1
            elif resp.status_code == 200:          # server says duplicate delivery
                out.duplicates += 1
            else:
                out.rejected.append((f.title, f"{resp.status_code} {_reason(resp)}"))
        return out
