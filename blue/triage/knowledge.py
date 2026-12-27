"""Local retrieval for the briefs (SRS M06-04): MITRE ATT&CK notes and the asset registry. No internet."""
import json
from functools import lru_cache
from pathlib import Path
from uuid import UUID

from sklearn.feature_extraction.text import TfidfVectorizer

from shared.services.asset_registry import load_assets


@lru_cache(maxsize=1)
def techniques() -> dict[str, dict]:
    rows = json.loads(Path(__file__).with_name("attack_notes.json").read_text(encoding="utf-8"))["techniques"]
    return {row["id"]: {**row, "investigate": tuple(row["investigate"])} for row in rows}


def technique(technique_id: str) -> dict:
    return techniques()[technique_id]


@lru_cache(maxsize=1)
def _index():
    notes = list(techniques().values())
    words = TfidfVectorizer(stop_words="english", token_pattern=r"[A-Za-z]{3,}")
    return notes, words, words.fit_transform([f"{n['name']} {n['name']} {n['tactic']} {n['summary']}" for n in notes])


def related(text: str, limit: int = 2) -> list[dict]:
    """The ATT&CK notes that fit a text best, best first. Empty if nothing fits."""
    notes, words, matrix = _index()
    scores = (matrix @ words.transform([text]).T).toarray().ravel()
    order = sorted(range(len(notes)), key=lambda i: -scores[i])
    return [notes[i] for i in order[:limit] if scores[i] > 0]


def asset_context(asset_id: UUID) -> dict:
    """Criticality from the GRC registry (API-01 data), and which systems depend on this one."""
    assets = load_assets()
    asset = assets[asset_id]
    return {"hostname": asset.hostname, "type": asset.asset_type.value, "tier": asset.criticality_tier,
            "mtd_minutes": asset.mtd_minutes, "standards": asset.applicable_standards, "owner": asset.business_owner,
            "needed_by": sorted(a.hostname for a in assets.values() if asset_id in a.dependencies)}
