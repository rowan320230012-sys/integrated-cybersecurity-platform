"""The ONLY place that reads other parts' data.

Alone: M01's sample files plus our own mock files.
Linked: once the risk part's hand-over file is received, its verified findings, incidents and
risks are used INSTEAD of the samples, so sample and received evidence are never mixed.
It is read only when a person presses the button, or uploads the file.
"""
import json
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

import httpx
from pydantic import BaseModel, Field, StringConstraints, ValidationError

from grc.compliance import store
from shared.models.finding import Finding
from shared.models.incident import Incident
from shared.services.asset_registry import load_assets
from shared.services.sarif import findings_from_sarif

ROOT = Path(__file__).resolve().parents[2]
FIXTURES, MOCK = ROOT / "fixtures", Path(__file__).parent / "mock"


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def assets() -> dict[str, dict]:
    return {str(key): a.model_dump(mode="json") for key, a in load_assets().items()}


class Treatment(BaseModel):
    strategy: str
    state: str


class RiskItem(BaseModel):
    risk_id: str
    title: str
    hostname: str
    method: str | None
    inherent_level: str | None
    residual_level: str | None
    control_ids: list[str]
    treatments: list[Treatment]


class RiskFinding(BaseModel):
    finding: Finding
    patch_status: Literal["verified", "failed"] | None  # the retest after a patch


class PolicyException(BaseModel):
    policy: str
    hostname: str
    valid_until: str


class PolicyRecommendation(BaseModel):
    policy: str
    hostname: str
    recommendation: str
    because: list[str]
    review_status: Literal["DRAFT", "SIGNED"]


class RiskExport(BaseModel):
    """What we use of the risk part's file. Other fields are ignored."""
    format: Annotated[str, StringConstraints(pattern=r"^risk-export/0\.1( |$)")] = Field(alias="schema")
    generated_at: datetime
    findings: list[RiskFinding] = Field(max_length=5000)
    incidents: list[Incident] = Field(max_length=5000)
    risks: list[RiskItem] = Field(max_length=5000)
    policy_exceptions: list[PolicyException] = Field(max_length=5000)
    policy_recommendations: list[PolicyRecommendation] = Field([], max_length=5000)  # not in older files


MAX_BYTES, SECONDS = 5_000_000, 10
RISK_SOURCE = "risk part"


def risk_address() -> str:
    """Set by whoever starts the app, never by a user of the screen."""
    return os.getenv("RISK_URL", "").strip().rstrip("/")


def receive(data: bytes, source: str) -> RiskExport:
    if len(data) > MAX_BYTES:
        raise ValueError("the file is larger than 5 MB")
    try:
        export = RiskExport.model_validate_json(data)
    except ValidationError as error:
        first = error.errors(include_context=False, include_input=False)[0]
        where = ".".join(str(p) for p in first["loc"]) or "file"
        raise ValueError(f"not a usable risk export ({where}: {first['msg']})") from None
    store.save_risk_export(source, export.model_dump(mode="json", by_alias=True))
    return export


def fetch_risk() -> RiskExport:
    if not risk_address():
        raise ValueError("RISK_URL is not set; set it, or upload the file by hand")
    data, end = b"", time.monotonic() + SECONDS
    try:
        # no redirects and no proxy: the key goes only to the configured address
        with httpx.Client(trust_env=False, timeout=5) as client, client.stream(
                "GET", f"{risk_address()}/api/v1/compliance/evidence",
                headers={"X-API-Key": os.getenv("GRC_COMPLIANCE_KEY", "")}) as reply:
            if reply.status_code != 200:
                raise ValueError(f"the risk part answered with status {reply.status_code}"
                                 + (": check GRC_COMPLIANCE_KEY" if reply.status_code in (401, 403) else ""))
            for part in reply.iter_bytes():
                data += part
                if len(data) > MAX_BYTES or time.monotonic() > end:
                    raise ValueError("the risk part sent too much or was too slow")
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError):
        raise ValueError("the risk part does not answer; the last copy is still used") from None
    return receive(data, "service")


def risk_state() -> dict | None:
    """The hand-over received last, or None while the samples are in use."""
    return store.risk_export()


def risks() -> tuple[list[dict], str]:
    """Risk items and where they come from."""
    if state := risk_state():
        return state["data"]["risks"], RISK_SOURCE
    return _read(MOCK / "risks.json"), "compliance mock"


def policy_exceptions() -> list[dict]:
    """Exceptions that the CISO signed in the risk part and that have not expired."""
    state, today = risk_state(), store.now()[:10]
    return [e for e in state["data"]["policy_exceptions"] if e["valid_until"] >= today] if state else []


def policy_recommendations() -> list[dict]:
    """Advice of after-action reviews in the risk part. A copy saved earlier may not have it."""
    state = risk_state()
    return state["data"].get("policy_recommendations", []) if state else []


def findings() -> list[dict]:
    if state := risk_state():
        return [{**f["finding"], "patch_status": f["patch_status"], "source": RISK_SOURCE}
                for f in state["data"]["findings"] if f["finding"]["verified"]]
    raw = [(_read(FIXTURES / "finding_sample.json"), "M01 sample")]
    raw += [(f, "M01 sample (SARIF)") for f in findings_from_sarif(_read(FIXTURES / "findings_sample.sarif"))]
    raw += [(f, "compliance mock") for f in _read(MOCK / "findings.json")]
    out = []
    for item, source in raw:
        finding = Finding.model_validate(item)
        if finding.verified:  # unverified findings never count as evidence
            out.append({**finding.model_dump(mode="json"), "patch_status": None, "source": source})
    return out


def incidents() -> list[dict]:
    if state := risk_state():
        return [{**i, "source": RISK_SOURCE} for i in state["data"]["incidents"]]
    raw = [(_read(FIXTURES / "incident_sample.json"), "M01 sample")]
    raw += [(i, "compliance mock") for i in _read(MOCK / "incidents.json")]
    return [{**Incident.model_validate(i).model_dump(mode="json"), "source": s} for i, s in raw]
