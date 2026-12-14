"""API-02 helpers (M01-03).

The tags are for correlation and scoring ONLY. Blue must call strip_tags()
before any ML feature extraction (SRS DEP-02).
"""
import re
from enum import Enum
from uuid import UUID

RUN_HEADER = "X-Exercise-Run-ID"
STAGE_HEADER = "X-Attack-Stage"
_NAMES = {RUN_HEADER.lower(), STAGE_HEADER.lower()}
# Matches tags written inside a log line, e.g.  X-Attack-Stage: recon
_IN_TEXT = re.compile(
    r"(X-Exercise-Run-ID|X-Attack-Stage)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_-]+)[\"']?",
    re.IGNORECASE)


class AttackStage(str, Enum):
    RECON = "recon"
    INITIAL_ACCESS = "initial_access"
    EXPLOITATION = "exploitation"
    POST_EXPLOITATION = "post_exploitation"


def tag_headers(run_id: UUID | str, stage: AttackStage | str) -> dict[str, str]:
    """Red adds these headers to every attack request."""
    return {RUN_HEADER: str(UUID(str(run_id))), STAGE_HEADER: AttackStage(stage).value}


def extract_tags(event) -> dict[str, str]:
    """Find the tags in a headers dict, a nested event or a syslog line."""
    found: dict[str, str] = {}
    if isinstance(event, str):
        for name, value in _IN_TEXT.findall(event):
            found[RUN_HEADER if name.lower() == RUN_HEADER.lower() else STAGE_HEADER] = value
    elif isinstance(event, dict):
        for key, value in event.items():
            if str(key).lower() == RUN_HEADER.lower():
                found[RUN_HEADER] = str(value)
            elif str(key).lower() == STAGE_HEADER.lower():
                found[STAGE_HEADER] = str(value)
            else:
                found.update(extract_tags(value))
    elif isinstance(event, list):
        for item in event:
            found.update(extract_tags(item))
    return found


def strip_tags(event):
    """Return a copy of the event with no trace of the tags."""
    if isinstance(event, str):
        return _IN_TEXT.sub("", event)
    if isinstance(event, dict):
        return {k: strip_tags(v) for k, v in event.items() if str(k).lower() not in _NAMES}
    if isinstance(event, list):
        return [strip_tags(item) for item in event]
    return event
