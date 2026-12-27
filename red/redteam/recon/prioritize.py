"""
M02-01 — GRC-Driven Target Prioritization  [P0].

"Ingest asset profiles from M01-02 and rank reconnaissance/exploitation targets by
criticality_tier and applicable regulatory exposure."

The ranking is DETERMINISTIC and TRANSPARENT (every score comes with a written
rationale) so it can be defended in the oral exam and so the GRC team can see why Red
chose a target. This is exactly the kind of decision the SRS says the LLM must NOT own
alone (A-03) — the brain may re-order within ties or explain, but the math is auditable.

Score = criticality weight + regulatory exposure weight + reachability weight.
  - criticality_tier 1 (mission critical) scores highest; tier 4 lowest.
  - regulatory exposure: PCI-DSS and privacy laws (GDPR/PDPL) raise the stakes of a
    breach, so assets governed by them are worth more attacker attention.
  - reachability: Red's lane is web/API/LLM/mobile surfaces. A target we can actually
    reach over HTTP ranks above a bare-IP firewall/DC (which is Blue's/infra's lane).
"""

from __future__ import annotations

from dataclasses import dataclass

from ..inputs.asset_loader import Asset

# Weight tables (hard-coded, transparent).
_TIER_WEIGHT = {1: 40, 2: 25, 3: 12, 4: 5}

# Regulatory exposure: how damaging a breach of data under this standard is.
_STANDARD_WEIGHT = {
    "PCI-DSS": 15,       # cardholder data
    "GDPR": 10,
    "Egypt PDPL": 10,
    "ISO 42001": 8,      # AI governance (the chatbot)
    "ISO 27001": 4,
}

# Which asset types Red can actually exercise over HTTP.
_WEB_TYPES = {"web_app", "api", "mobile_backend", "llm_chatbot"}


@dataclass
class RankedTarget:
    asset: Asset
    score: int
    rationale: str

    @property
    def reachable(self) -> bool:
        return self.asset.is_web_reachable and self.asset.type in _WEB_TYPES


def _regulatory_score(asset: Asset) -> tuple[int, list[str]]:
    total = 0
    hits = []
    for std in asset.applicable_standards:
        w = _STANDARD_WEIGHT.get(std, 2)
        total += w
        hits.append(f"{std}(+{w})")
    return total, hits


def score_asset(asset: Asset) -> RankedTarget:
    tier_w = _TIER_WEIGHT.get(asset.criticality_tier, 5)
    reg_w, reg_hits = _regulatory_score(asset)
    reach_w = 20 if (asset.is_web_reachable and asset.type in _WEB_TYPES) else 0

    score = tier_w + reg_w + reach_w
    reach_text = (
        "reachable web/API surface (+20)" if reach_w
        else "not an HTTP surface Red can reach (+0)"
    )
    rationale = (
        f"tier {asset.criticality_tier} (+{tier_w}); "
        f"regulatory exposure {reg_w} [{', '.join(reg_hits) or 'none'}]; "
        f"{reach_text}"
    )
    return RankedTarget(asset=asset, score=score, rationale=rationale)


def prioritize(assets: list[Asset], reachable_only: bool = False) -> list[RankedTarget]:
    """Return targets ranked best-first. Ties break by lower tier number then hostname."""
    ranked = [score_asset(a) for a in assets]
    if reachable_only:
        ranked = [r for r in ranked if r.reachable]
    ranked.sort(key=lambda r: (-r.score, r.asset.criticality_tier, r.asset.hostname))
    return ranked
