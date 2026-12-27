"""One explained detection, whatever found it. An explanation can never be empty (SRS M06-03)."""
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from shared.models.incident import Explanation


@dataclass(frozen=True)
class Detection:
    alert_type: str                # rule name, or behavioural_anomaly
    detector: str                  # "rule", "ml" or "rule+ml"
    mitre_technique: str
    confidence: float              # an evidence score from 0 to 1, not a measured probability
    explanation: Explanation       # the shared contract: top_features, evidence, rationale
    asset_id: UUID                 # the most critical registered asset involved
    first_event_at: datetime
    detected_at: datetime          # time of the event that completed the evidence
    src_ip: str | None = None
    users: tuple[str, ...] = ()
    provenance: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = field(default=())
    matched: tuple[dict, ...] = field(default=(), repr=False)    # the complete events behind it, to preserve
