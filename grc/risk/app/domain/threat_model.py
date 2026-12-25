"""Single points of failure and STRIDE suggestions from the asset graph (M10-02).

Fixed rules, no AI model. An edge A -> B means that A depends on B. The registry has no
field for a standby system, so every asset that others need is only a possible SPOF.
"""
import json
from collections.abc import Mapping
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel

from shared.models.asset import Asset
from shared.models.finding import Stride

CONFIG = json.loads((Path(__file__).resolve().parents[2] / "config" / "stride.json")
                    .read_text(encoding="utf-8"))


class Spof(BaseModel):
    asset_id: UUID
    hostname: str
    needed_directly_by: list[str]
    all_affected: list[str]  # directly, or through another asset
    highest_tier_affected: int  # 1 is the most critical
    shortest_mtd_affected: int


class Threat(BaseModel):
    category: Stride
    question: str


class DataFlow(BaseModel):
    """One dependency, seen as data that moves between two assets."""
    source: str
    target: str
    categories: list[Stride]


class ThreatModel(BaseModel):
    asset_id: UUID
    hostname: str
    element: str
    threats: list[Threat]
    data_flows: list[DataFlow]


def find_spofs(assets: Mapping[UUID, Asset]) -> list[Spof]:
    """Assets that at least one other asset needs, the widest effect first."""
    needed_by: dict[UUID, set[UUID]] = {asset_id: set() for asset_id in assets}
    for asset in assets.values():
        for needed in asset.dependencies:
            needed_by[needed].add(asset.asset_id)
    found = []
    for asset_id, direct in needed_by.items():
        affected, waiting = set(), list(direct)
        while waiting:
            current = waiting.pop()
            if current not in affected:  # also stops at a dependency loop
                affected.add(current)
                waiting.extend(needed_by[current])
        affected.discard(asset_id)
        if affected:
            hit = [assets[one] for one in affected]
            found.append(Spof(
                asset_id=asset_id, hostname=assets[asset_id].hostname,
                needed_directly_by=sorted(assets[one].hostname for one in direct - {asset_id}),
                all_affected=sorted(one.hostname for one in hit),
                highest_tier_affected=min(one.criticality_tier for one in hit),
                shortest_mtd_affected=min(one.mtd_minutes for one in hit)))
    return sorted(found, key=lambda s: (-len(s.all_affected), s.highest_tier_affected, s.hostname))


def model_asset(asset: Asset, assets: Mapping[UUID, Asset]) -> ThreatModel:
    element = CONFIG["asset_elements"][asset.asset_type.value]
    return ThreatModel(
        asset_id=asset.asset_id, hostname=asset.hostname, element=element,
        threats=[Threat(category=name, question=CONFIG["questions"][name])
                 for name in CONFIG["elements"][element]],
        data_flows=[DataFlow(source=asset.hostname, target=assets[needed].hostname,
                             categories=CONFIG["elements"]["data_flow"])
                    for needed in asset.dependencies])
