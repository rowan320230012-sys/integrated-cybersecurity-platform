from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4
from pydantic import BaseModel, Field


class AssetType(str, Enum):
    WEB_APP = "web_app"
    API = "api"
    LLM_CHATBOT = "llm_chatbot"
    WINDOWS_AD_SERVER = "windows_ad_server"
    WINDOWS_SERVER = "windows_server"
    LINUX_HOST = "linux_host"
    FIREWALL = "firewall"
    DATABASE = "database"
    MOBILE_BACKEND = "mobile_backend"


class NetworkZone(str, Enum):
    DMZ = "dmz"
    INTERNAL = "internal"
    USER_LAN = "user_lan"
    MANAGEMENT = "management"


class Asset(BaseModel):
    asset_id: UUID = Field(default_factory=uuid4)
    hostname: str = Field(min_length=1)
    ip_or_url: str = Field(min_length=1)          # "10.10.0.11" or "http://10.10.0.11:8080"
    asset_type: AssetType
    criticality_tier: int = Field(ge=1, le=4)     # 1 = most critical

    mtd_minutes: int = Field(gt=0)
    rpo_minutes: int = Field(ge=0)

    applicable_standards: list[str] = Field(default_factory=list)
    business_owner: str                           # synthetic names only
    network_zone: NetworkZone
    dependencies: list[UUID] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AssetProfile(BaseModel):
    """Exactly what API-01 returns."""
    asset_id: UUID
    hostname: str
    ip_or_url: str
    criticality_tier: int
    mtd_minutes: int
    rpo_minutes: int
    applicable_standards: list[str]