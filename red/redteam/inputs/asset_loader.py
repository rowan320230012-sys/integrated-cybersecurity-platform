"""
Load asset criticality profiles. STANDALONE source = fixtures/assets.json (the same
field names M01 publishes at GET /api/v1/assets/profile). This is the one module we'd
swap at integration time; everything downstream uses the Asset dataclass.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..config import DEFAULT_ASSETS_FILE


@dataclass(frozen=True)
class Asset:
    asset_id: str
    hostname: str
    type: str
    criticality_tier: int
    ip_or_url: str
    mtd_minutes: int | None = None
    rpo_minutes: int | None = None
    applicable_standards: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_web_reachable(self) -> bool:
        """Red attacks web/API surfaces; a bare IP (firewall, DC) is out of our lane."""
        return self.ip_or_url.startswith("http://") or self.ip_or_url.startswith("https://")

    @property
    def base_url(self) -> str | None:
        return self.ip_or_url if self.is_web_reachable else None


def load_assets(path: Path | str | None = None) -> list[Asset]:
    p = Path(path) if path else DEFAULT_ASSETS_FILE
    raw = json.loads(p.read_text(encoding="utf-8"))
    items = raw["assets"] if isinstance(raw, dict) and "assets" in raw else raw
    assets: list[Asset] = []
    for a in items:
        assets.append(
            Asset(
                asset_id=a["asset_id"],
                hostname=a["hostname"],
                type=a.get("type", "unknown"),
                criticality_tier=int(a["criticality_tier"]),
                ip_or_url=a["ip_or_url"],
                mtd_minutes=a.get("mtd_minutes"),
                rpo_minutes=a.get("rpo_minutes"),
                applicable_standards=tuple(a.get("applicable_standards", [])),
            )
        )
    return assets
