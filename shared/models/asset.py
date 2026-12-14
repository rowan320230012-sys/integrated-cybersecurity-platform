"""Asset models for the synthetic enterprise registry (M01-01 / API-01)."""
from datetime import datetime, timezone
from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, model_validator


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
    rto_minutes: int = Field(gt=0)              # time to restore the system
    wrt_minutes: int = Field(ge=0)              # time to check it and resume work

    applicable_standards: list[str] = Field(default_factory=list)
    business_owner: str                           # synthetic names only
    network_zone: NetworkZone
    dependencies: list[UUID] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def recovery_fits_in_mtd(self):
        """SRS M12-01: RTO + WRT <= MTD. RPO is tracked separately."""
        if self.rto_minutes + self.wrt_minutes > self.mtd_minutes:
            raise ValueError("rto_minutes + wrt_minutes must not exceed mtd_minutes")
        return self


class Identity(BaseModel):
    """An invented user or service account. No passwords and no real people."""
    identity_id: UUID
    username: str = Field(min_length=1)
    display_name: str = Field(min_length=1)
    role: str = Field(min_length=1)
    privileged: bool
    asset_ids: list[UUID] = Field(min_length=1)   # where the account is used
    synthetic: Literal[True]


class AssetProfile(BaseModel):
    """Exactly what API-01 returns."""
    asset_id: UUID
    hostname: str
    ip_or_url: str
    criticality_tier: int
    mtd_minutes: int
    rpo_minutes: int
    applicable_standards: list[str]
