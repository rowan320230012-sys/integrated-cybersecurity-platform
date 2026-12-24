"""The ONLY place that reads other parts' data. Swap this module when integration starts.

Today: M01's sample files plus our own mock files. Nothing is fetched over the network.
"""
import json
from pathlib import Path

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


def findings() -> list[dict]:
    raw = [(_read(FIXTURES / "finding_sample.json"), "M01 sample")]
    raw += [(f, "M01 sample (SARIF)") for f in findings_from_sarif(_read(FIXTURES / "findings_sample.sarif"))]
    raw += [(f, "compliance mock") for f in _read(MOCK / "findings.json")]
    out = []
    for item, source in raw:
        finding = Finding.model_validate(item)
        if finding.verified:  # unverified findings never count as evidence
            out.append({**finding.model_dump(mode="json"), "source": source})
    return out


def incidents() -> list[dict]:
    raw = [(_read(FIXTURES / "incident_sample.json"), "M01 sample")]
    raw += [(i, "compliance mock") for i in _read(MOCK / "incidents.json")]
    return [{**Incident.model_validate(i).model_dump(mode="json"), "source": s} for i, s in raw]
