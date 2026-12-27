"""Detections as API-04 incidents for the shared API and GRC (SRS M01-05, M07-04).

The model is shared/models/incident.py, unchanged. The three times are only filled in when both ends are known.
"""
import hashlib
from datetime import datetime
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from blue.response.gate import DRY_RUN, EXECUTED, FAILED, PENDING, REFUSED, REJECTED, Request
from blue.triage.detection import Detection
from shared.models.incident import Containment, Incident
from shared.services.asset_registry import load_assets

# A dry run or a refused action contained nothing. GRC lowers residual risk for "executed", so it must not get that.
_STATUS = {PENDING: "pending_approval", DRY_RUN: "pending_approval", EXECUTED: "executed", FAILED: "failed",
           REFUSED: "rejected", REJECTED: "rejected"}


def incident_id(d: Detection) -> UUID:
    """The same detection always gets the same ID, so sending it twice creates one incident.
    The provenance belongs to it: the same log lines as lab and as synthetic data are two incidents."""
    key = "|".join(map(str, (d.alert_type, d.mitre_technique, d.asset_id, d.src_ip, ",".join(d.users),
                             d.first_event_at.isoformat(), d.detected_at.isoformat(), ",".join(d.provenance))))
    return UUID(bytes=hashlib.sha256(key.encode()).digest()[:16], version=4)


def containment(request: Request | None, tier: int) -> Containment:
    if request is None:
        return Containment(action="investigate (no safe automatic action)", status="pending_approval", tier=tier)
    suffix = " (dry run)" if request.status == DRY_RUN else " (refused: protected)" if request.status == REFUSED else ""
    approver = request.approver or ("automatic policy (tier 3/4)" if request.status == EXECUTED else None)
    return Containment(action=f"{request.kind} {request.target}{suffix}", status=_STATUS[request.status],
                       approved_by=approver, tier=tier)


def build(d: Detection, request: Request | None = None, run_id: UUID | None = None) -> Incident:
    contained = datetime.fromisoformat(request.at) if request and request.status == EXECUTED else None
    first, detected = d.first_event_at, d.detected_at
    return Incident(
        incident_id=incident_id(d), exercise_run_id=run_id, asset_id=d.asset_id, alert_type=d.alert_type,
        mitre_attack_id=d.mitre_technique, confidence=d.confidence, xai_explanation=d.explanation,
        first_event_at=first, detected_at=detected, contained_at=contained,
        mttd_sec=(detected - first).total_seconds(),
        mttc_sec=(contained - detected).total_seconds() if contained else None,
        containment=containment(request, load_assets()[d.asset_id].criticality_tier))


def apply_decision(incident: Incident, request: Request) -> Incident:
    """The incident with the newest state of its response request."""
    data = incident.model_dump(mode="json")
    data["containment"] = containment(request, incident.containment.tier).model_dump(mode="json")
    if request.status == EXECUTED:
        data["contained_at"] = request.at
        data["mttc_sec"] = (datetime.fromisoformat(request.at) - incident.detected_at).total_seconds()
    return Incident.model_validate(data)


def send(incident: Incident, base_url: str, api_key: str) -> str:
    """"created", "duplicate" or "updated". The API must be local (SRS A-02)."""
    host = urlsplit(base_url).hostname or ""
    try:
        local = ip_address(host).is_private
    except ValueError:
        local = "." not in host and host != ""       # localhost or a Docker service name
    if not local:
        raise ValueError("the shared API must be on this computer or in the lab network")
    headers, body = {"X-API-Key": api_key}, incident.model_dump(mode="json")
    url = f"{base_url.rstrip('/')}/api/v1/incidents"
    reply = httpx.post(url, json=body, headers=headers, timeout=10)
    if reply.status_code == 409:                     # known already, and something changed
        change = {k: body[k] for k in ("containment", "contained_at", "resolved_at") if body[k] is not None}
        httpx.patch(f"{url}/{incident.incident_id}", json=change, headers=headers, timeout=10).raise_for_status()
        return "updated"
    reply.raise_for_status()
    return "created" if reply.status_code == 201 else "duplicate"
