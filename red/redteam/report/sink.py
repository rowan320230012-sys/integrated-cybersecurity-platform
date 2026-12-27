"""
Output sink — where verified findings go. STANDALONE = write JSON + SARIF files under
red/out/. This is the ONE module that would change at integration time to POST to
API-03 (POST /api/v1/findings) with the RED_API_KEY; the engine does not care which.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..report.models import Finding
from .sarif import to_contract_json_list, to_grc_contract_json_list, to_sarif


class FileSink:
    """Writes findings to disk (the standalone default)."""

    def __init__(self, out_dir: Path):
        self.out_dir = out_dir
        out_dir.mkdir(parents=True, exist_ok=True)

    def emit(self, findings: list[Finding], run_id: str) -> dict[str, Path]:
        json_path = self.out_dir / f"findings_{run_id}.json"
        sarif_path = self.out_dir / f"findings_{run_id}.sarif"
        grc_path = self.out_dir / f"findings_grc_{run_id}.json"
        json_path.write_text(
            json.dumps(to_contract_json_list(findings), indent=2), encoding="utf-8")
        sarif_path.write_text(
            json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
        # same findings, handout's Red->GRC field names (DEP-01 compatibility alias)
        grc_path.write_text(
            json.dumps(to_grc_contract_json_list(findings), indent=2), encoding="utf-8")
        return {"json": json_path, "sarif": sarif_path, "grc": grc_path}


class ApiSink:
    """INTEGRATION-ONLY placeholder (do not use until the team starts integration).

    Posts each finding to the shared M01 API. Kept here so the swap is obvious and small;
    it is NOT wired into the standalone engine and needs the running M01 server + RED_API_KEY.
    """

    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def emit(self, findings: list[Finding], run_id: str) -> dict:
        raise NotImplementedError(
            "ApiSink is for the later integration phase only. Standalone runs use FileSink. "
            "When integration starts: POST to {base}/api/v1/findings with header "
            "X-API-Key=<RED_API_KEY>, sending either one finding JSON or one SARIF document."
        )
