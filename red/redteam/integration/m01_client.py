"""
M01 integration client — the Red engine as a CLIENT of the shared platform API (project
bonus: Red ↔ Blue ↔ GRC wired through one contract).

At integration time Red stops reading a local fixture and instead:
  * PULLS asset criticality profiles from  GET  /api/v1/assets/details   (API-01)
  * OPENS an exercise run with            POST /api/v1/exercises         (API-02)
  * PUSHES every verified finding to      POST /api/v1/findings          (API-03)

The shared API (`shared/`) is the hub: once a finding is stored it is queued to GRC (outbox)
and Blue can read it with GET /api/v1/findings. Pushing Red's verified findings there is what
closes the Red→Blue→GRC loop — no team imports another team's code, they share the contract.

SAFETY: the hub runs on loopback (127.0.0.1:8000), so it is INSIDE the same hard-coded
allowlist that gates attack traffic. The client asserts the allowlist on its own base URL, so
a misconfigured off-host API endpoint is refused exactly like an off-scope target would be.
"""

from __future__ import annotations

import requests

from ..inputs.asset_loader import Asset
from ..safety.allowlist import assert_url_allowed

# Platform standard names -> the names Red's prioritiser weights, so the GRC rationale and
# scores come out clean (purely cosmetic; ranking is dominated by tier either way).
_STANDARD_ALIAS = {
    "ISO27001": "ISO 27001",
    "ISO42001": "ISO 42001",
    "EGYPT-PDPL": "Egypt PDPL",
    "EGYPT_PDPL": "Egypt PDPL",
    "PDPL": "Egypt PDPL",
}


class M01Client:
    """Thin, allowlist-gated HTTP client for the shared platform API."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        assert_url_allowed(self.base_url)   # the hub must be in-scope too (loopback / lab subnet)
        self.api_key = api_key
        self.timeout = timeout
        self._s = requests.Session()
        self._s.headers.update({"X-API-Key": api_key})

    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    # -- API-01: assets ----------------------------------------------------
    def fetch_assets(self) -> list[Asset]:
        """GET /api/v1/assets/details → Red Asset list (maps asset_type → type)."""
        r = self._s.get(self._url("/api/v1/assets/details"), timeout=self.timeout)
        r.raise_for_status()
        out: list[Asset] = []
        for a in r.json():
            stds = tuple(_STANDARD_ALIAS.get(s, s) for s in a.get("applicable_standards", []))
            out.append(Asset(
                asset_id=str(a["asset_id"]),
                hostname=a["hostname"],
                type=a.get("asset_type", a.get("type", "unknown")),
                criticality_tier=int(a["criticality_tier"]),
                ip_or_url=a["ip_or_url"],
                mtd_minutes=a.get("mtd_minutes"),
                rpo_minutes=a.get("rpo_minutes"),
                applicable_standards=stds,
            ))
        return out

    # -- API-02: exercises -------------------------------------------------
    def create_exercise(self, name: str, asset_ids: list[str]) -> str:
        r = self._s.post(self._url("/api/v1/exercises"),
                         json={"name": name, "target_asset_ids": asset_ids},
                         timeout=self.timeout)
        r.raise_for_status()
        return r.json()["run_id"]

    def close_exercise(self, run_id: str) -> None:
        self._s.patch(self._url(f"/api/v1/exercises/{run_id}"),
                      json={"status": "completed"}, timeout=self.timeout)

    # -- API-03: findings --------------------------------------------------
    def post_finding(self, finding: dict) -> requests.Response:
        return self._s.post(self._url("/api/v1/findings"), json=finding, timeout=self.timeout)

    def list_findings(self, run_id: str | None = None) -> list[dict]:
        params = {"run_id": run_id} if run_id else {}
        r = self._s.get(self._url("/api/v1/findings"), params=params, timeout=self.timeout)
        r.raise_for_status()
        return r.json()
