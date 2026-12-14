"""Loads the asset registry from fixtures/assets.json (a database replaces this later)."""
import json
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from shared.models.asset import Asset, Identity

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "assets.json"


@lru_cache(maxsize=1)
def load_assets() -> dict[UUID, Asset]:
    """Read and validate once, then serve from memory."""
    rows = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assets: dict[UUID, Asset] = {}
    hostnames: set[str] = set()
    for row in rows:
        if "asset_id" not in row:
            raise ValueError("every fixture asset needs a fixed asset_id")
        asset = Asset.model_validate(row)
        if asset.asset_id in assets or asset.hostname in hostnames:
            raise ValueError(f"duplicate asset: {asset.hostname}")
        assets[asset.asset_id] = asset
        hostnames.add(asset.hostname)
    for asset in assets.values():
        if any(dep not in assets for dep in asset.dependencies):
            raise ValueError(f"unknown dependency on {asset.hostname}")
    return assets


@lru_cache(maxsize=1)
def load_identities() -> list[Identity]:
    rows = json.loads(FIXTURE.with_name("identities.json").read_text(encoding="utf-8"))
    identities = [Identity.model_validate(row) for row in rows]
    assets = load_assets()
    for identity in identities:
        if any(asset_id not in assets for asset_id in identity.asset_ids):
            raise ValueError(f"unknown asset for {identity.username}")
    return identities
