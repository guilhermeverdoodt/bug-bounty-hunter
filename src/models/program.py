"""Bug bounty program models."""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class AssetType(str, enum.Enum):
    URL = "url"
    WILDCARD = "wildcard"
    API = "api"
    MOBILE = "mobile"
    SOURCE_CODE = "source_code"
    OTHER = "other"


class ProgramScope(BaseModel):
    asset: str
    asset_type: AssetType = AssetType.URL
    in_scope: bool = True
    instruction: str = ""


class BountyProgram(BaseModel):
    id: str
    platform: str  # hackerone, bugcrowd, intigriti
    name: str
    handle: str
    url: str = ""
    description: str = ""

    # Money
    min_bounty: float = 0
    max_bounty: float = 0
    avg_bounty: float = 0
    currency: str = "USD"

    # Stats
    reports_resolved: int = 0
    response_time_hours: float = 0
    resolution_time_hours: float = 0

    # Scope
    scope: list[ProgramScope] = Field(default_factory=list)

    # Meta
    launched_at: datetime | None = None
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    is_new: bool = False
    state: str = "open"

    # Calculated
    opportunity_score: float = 0
    competition_level: str = "unknown"

    @property
    def in_scope_assets(self) -> list[ProgramScope]:
        return [s for s in self.scope if s.in_scope]

    @property
    def wildcard_domains(self) -> list[str]:
        return [
            s.asset.replace("*.", "")
            for s in self.in_scope_assets
            if s.asset_type == AssetType.WILDCARD or s.asset.startswith("*.")
        ]

    @property
    def web_targets(self) -> list[str]:
        return [
            s.asset for s in self.in_scope_assets
            if s.asset_type in (AssetType.URL, AssetType.WILDCARD, AssetType.API)
        ]
