"""SPOF and STRIDE endpoints (M10-02), for the CISO and admin roles. They store nothing."""
from fastapi import APIRouter, Depends

from grc.risk.app.api.risks import allowed
from grc.risk.app.domain.threat_model import Spof, ThreatModel, find_spofs, model_asset
from grc.risk.app.ingestion.fixtures import load_assets

router = APIRouter(prefix="/api/v1/threat-models", tags=["Threat modeling"],
                   dependencies=[Depends(allowed)])


@router.get("", response_model=list[ThreatModel])
def list_threat_models():
    """STRIDE categories to consider for every asset and data flow."""
    assets = load_assets()
    return [model_asset(asset, assets) for asset in assets.values()]


@router.get("/spof", response_model=list[Spof])
def list_spofs():
    """Assets whose failure stops others. The registry does not say if a standby exists."""
    return find_spofs(load_assets())
