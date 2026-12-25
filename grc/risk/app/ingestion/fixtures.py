"""Read the shared sample files and validate them with M01's models.

This is the only module that reads inputs owned by other members. It checks the
format only: the `verified` rule for findings (M10-03) is in services/findings.py.
"""
import json
from pathlib import Path
from uuid import UUID

from shared.models.asset import Asset
from shared.models.finding import Finding
from shared.models.incident import Incident
from shared.services.asset_registry import load_assets as load_shared_assets
from shared.services.sarif import findings_from_sarif

FIXTURES = Path(__file__).resolve().parents[4] / "fixtures"


def _read(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def load_assets() -> dict[UUID, Asset]:
    return load_shared_assets()


def load_finding() -> Finding:
    return Finding.model_validate(_read("finding_sample.json"))


def load_sarif_findings() -> list[Finding]:
    return [Finding.model_validate(item)
            for item in findings_from_sarif(_read("findings_sample.sarif"))]


def load_incident() -> Incident:
    return Incident.model_validate(_read("incident_sample.json"))
