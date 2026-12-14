"""API-01: asset criticality (M01-02)."""
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query

from shared.models.asset import Asset, AssetProfile, Identity
from shared.services.asset_registry import load_assets, load_identities

router = APIRouter(prefix="/api/v1/assets", tags=["API-01 Assets"])


# /profile must stay above /{asset_id}, otherwise "profile" is read as an ID.
@router.get("/profile", response_model=list[AssetProfile])
def asset_profiles(
    asset_id: UUID | None = None,
    hostname: str | None = None,
    max_tier: int | None = Query(None, ge=1, le=4, description="2 returns tiers 1 and 2"),
):
    return [
        a.model_dump()
        for a in load_assets().values()
        if (asset_id is None or a.asset_id == asset_id)
        and (hostname is None or a.hostname == hostname)
        and (max_tier is None or a.criticality_tier <= max_tier)
    ]


@router.get("/details", response_model=list[Asset])
def asset_details():
    """Full records (type, zone, dependencies, RTO, WRT). API-01 stays as the SRS defines it."""
    return list(load_assets().values())


@router.get("/identities", response_model=list[Identity])
def identities():
    """Invented users and service accounts (M01-01)."""
    return load_identities()


@router.get("/{asset_id}", response_model=AssetProfile)
def asset_by_id(asset_id: UUID):
    asset = load_assets().get(asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Unknown asset_id")
    return asset.model_dump()
