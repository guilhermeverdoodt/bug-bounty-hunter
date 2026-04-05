"""Target and recon data models."""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class TargetStatus(str, enum.Enum):
    NEW = "new"
    RECON = "recon"
    ANALYZING = "analyzing"
    INTERESTING = "interesting"
    BORING = "boring"
    TESTING = "testing"
    REPORTED = "reported"


class SubdomainInfo(BaseModel):
    subdomain: str
    ips: list[str] = Field(default_factory=list)
    cname: str = ""
    status_code: int | None = None
    title: str = ""
    techs: list[str] = Field(default_factory=list)
    alive: bool = False


class TechInfo(BaseModel):
    name: str
    version: str = ""
    category: str = ""
    cves: list[str] = Field(default_factory=list)


class EndpointInfo(BaseModel):
    url: str
    method: str = "GET"
    status: int | None = None
    params: list[str] = Field(default_factory=list)
    has_inputs: bool = False
    has_upload: bool = False
    has_auth: bool = False
    content_type: str = ""


class ReconData(BaseModel):
    subdomains: list[SubdomainInfo] = Field(default_factory=list)
    techs: list[TechInfo] = Field(default_factory=list)
    endpoints: list[EndpointInfo] = Field(default_factory=list)
    dns: dict[str, list[str]] = Field(default_factory=dict)
    wayback_urls: list[str] = Field(default_factory=list)
    js_files: list[str] = Field(default_factory=list)
    secrets: list[dict[str, str]] = Field(default_factory=list)
    interesting_files: list[str] = Field(default_factory=list)
    takeover_candidates: list[str] = Field(default_factory=list)


class Target(BaseModel):
    id: str = ""
    program_id: str
    program_name: str = ""
    platform: str = ""
    domain: str
    asset_type: str = "url"
    status: TargetStatus = TargetStatus.NEW
    recon: ReconData = Field(default_factory=ReconData)
    score: float = 0
    max_bounty: float = 0
    notes: list[str] = Field(default_factory=list)
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_scanned: datetime | None = None
    scan_count: int = 0

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = f"{self.platform}:{self.program_id}:{self.domain}"
