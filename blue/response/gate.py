"""Who may decide what (SRS M07-02), and the one place that calls a driver.

- An action on a protected target is refused, also if a person approved it. This is checked again before every call.
- Tier 1 and 2: a person must approve.
- Tier 3 and 4: only block_ip runs without a person, and only from confidence 0.90.
- Everything is dry-run unless `live=True`.
Recommendations come from a fixed table. A language model has no way to create, approve or run an action.
"""
import json
import os
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from blue.response.actions import Action, ActionKind
from blue.response.drivers import DEFAULT, DRIVERS
from blue.response.guard import refusal
from blue.triage.detection import Detection
from shared.services.asset_registry import load_assets

AUTO_CONFIDENCE = 0.90
PENDING, REJECTED, FAILED, REFUSED = "pending_approval", "rejected", "failed", "refused"
EXECUTED, DRY_RUN = "executed", "dry_run"     # kept apart: a dry run changed nothing


@dataclass(frozen=True)
class Request:
    """One line of the action log. Every change adds a new line; no line is changed."""
    request_id: str
    incident_id: str
    at: str
    kind: str
    target: str
    driver: str
    commands: list[list[str]]
    asset: str
    tier: int
    confidence: float
    reason: str                    # the explanation of the detection
    features: list[str]
    evidence: list[str]
    status: str
    decision: str                  # why it runs, waits or is refused
    dry_run: bool
    approver: str | None = None
    result: str = ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def recommend(d: Detection) -> list[Action]:
    """The first action is the preferred one. Nothing for ARP: the attacker's address is not known."""
    actions = []
    if d.src_ip:
        actions.append(Action(ActionKind.BLOCK_IP, d.src_ip))
    if d.alert_type == "kerberoasting":
        actions += [Action(ActionKind.DISABLE_USER, user) for user in d.users]
    return actions


class Responder:
    def __init__(self, log: Path, live: bool = False):
        self.log, self.live = Path(log), live
        self.requests: dict[str, Request] = {}
        self.damaged: list[int] = []   # line numbers, for example a line cut off by a power failure
        if self.log.exists():
            for number, line in enumerate(self.log.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
                if not line:
                    continue
                try:
                    row = Request(**json.loads(line))
                except (ValueError, TypeError):
                    self.damaged.append(number)
                else:
                    self.requests[row.request_id] = row

    def _save(self, request: Request) -> Request:
        self.log.parent.mkdir(parents=True, exist_ok=True)
        with self.log.open("a+b") as file:
            if file.tell():                       # a line that was cut off must not swallow this one
                file.seek(-1, os.SEEK_END)
                if file.read(1) != b"\n":
                    file.write(b"\n")
            file.write(json.dumps(asdict(request)).encode() + b"\n")
            file.flush()
            os.fsync(file.fileno())
        self.requests[request.request_id] = request
        return request

    def request(self, action: Action, d: Detection, incident_id: str = "", driver: str | None = None) -> Request:
        name = driver or DEFAULT[action.kind]
        if name not in DRIVERS or action.kind not in DRIVERS[name].kinds:
            raise ValueError(f"driver {name} cannot do {action.kind.value}")
        asset, tier = self._tier(action, d)
        row = Request(
            request_id=str(uuid4()), incident_id=incident_id, at=_now(), kind=action.kind.value,
            target=action.target, driver=name, commands=DRIVERS[name].plan(action),
            asset=asset, tier=tier, confidence=d.confidence,
            reason=d.explanation.rationale,
            features=[f"{f.name} (+{f.contribution:g})" for f in d.explanation.top_features],
            evidence=list(d.explanation.evidence), status=PENDING, decision="",
            dry_run=not self.live)
        if why := refusal(action):
            return self._save(replace(row, status=REFUSED, decision=why))
        if tier <= 2:
            return self._save(replace(row, decision=f"tier {tier} asset: a person must approve"))
        if action.kind is not ActionKind.BLOCK_IP:
            return self._save(replace(row, decision=f"{action.kind.value} has a high impact: a person must approve"))
        if d.confidence < AUTO_CONFIDENCE:
            return self._save(replace(row, decision=f"confidence {d.confidence:.2f} is below {AUTO_CONFIDENCE:.2f}: "
                                                    "a person must approve"))
        return self._run(replace(row, decision=f"automatic: low impact, tier {tier}, confidence {d.confidence:.2f}"))

    def approve(self, request_id: str, approver: str) -> Request:
        row = self._waiting(request_id, approver)
        return self._run(replace(row, approver=approver.strip(), decision="approved by a person"))

    def reject(self, request_id: str, approver: str, reason: str) -> Request:
        row = self._waiting(request_id, approver)
        if not reason.strip():
            raise ValueError("a rejection needs a reason")
        return self._save(replace(row, at=_now(), status=REJECTED, approver=approver.strip(), decision=reason.strip()))

    def _waiting(self, request_id: str, approver: str) -> Request:
        if not approver.strip():
            raise ValueError("the name of the person who decides is required")
        row = self.requests.get(request_id)
        if row is None:
            raise ValueError("unknown request_id")
        if row.status != PENDING:
            raise ValueError(f"already decided: {row.status}")
        return row

    def _run(self, row: Request) -> Request:
        """The only place that calls a driver."""
        action = Action(ActionKind(row.kind), row.target)
        if why := refusal(action):
            return self._save(replace(row, at=_now(), status=REFUSED, decision=why))
        if not self.live:
            return self._save(replace(row, at=_now(), status=DRY_RUN, result="nothing was changed"))
        try:
            result = DRIVERS[row.driver].run(action)
        except (RuntimeError, OSError, ValueError) as problem:
            return self._save(replace(row, at=_now(), status=FAILED, dry_run=False, result=str(problem)[:300]))
        except Exception as problem:  # subprocess errors: the log must still get its line
            return self._save(replace(row, at=_now(), status=FAILED, dry_run=False, result=type(problem).__name__))
        return self._save(replace(row, at=_now(), status=EXECUTED, dry_run=False, result=result))

    @staticmethod
    def _tier(action: Action, d: Detection) -> tuple[str, int]:
        """The more critical of the attacked asset and the target of the action."""
        assets = load_assets()
        involved = [assets[d.asset_id]]
        involved += [a for a in assets.values() if action.target in (a.hostname.lower(), a.ip_or_url)
                     or f"//{action.target}:" in a.ip_or_url]
        worst = min(involved, key=lambda a: a.criticality_tier)
        return worst.hostname, worst.criticality_tier
