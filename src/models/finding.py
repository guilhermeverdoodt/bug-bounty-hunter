"""Vulnerability finding models."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnType(str, enum.Enum):
    SUBDOMAIN_TAKEOVER = "subdomain_takeover"
    EXPOSED_SECRETS = "exposed_secrets"
    OPEN_REDIRECT = "open_redirect"
    CORS_MISCONFIG = "cors_misconfig"
    IDOR = "idor"
    SSRF = "ssrf"
    XSS = "xss"
    SQLI = "sql_injection"
    INFO_DISCLOSURE = "info_disclosure"
    MISCONFIG = "misconfiguration"
    BROKEN_AUTH = "broken_auth"
    API_SECURITY = "api_security"
    SSTI = "ssti"
    CSRF = "csrf"
    RATE_LIMIT = "rate_limit"
    OTHER = "other"


class FindingStatus(str, enum.Enum):
    FOUND = "found"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    REPORTED = "reported"
    ACCEPTED = "accepted"
    PAID = "paid"


# Realistic bounty ranges by severity
BOUNTY_RANGES: dict[Severity, tuple[float, float]] = {
    Severity.CRITICAL: (3000, 15000),
    Severity.HIGH: (1000, 5000),
    Severity.MEDIUM: (300, 1500),
    Severity.LOW: (50, 500),
    Severity.INFO: (0, 0),
}


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    target_id: str
    program_id: str
    platform: str = ""

    title: str
    vuln_type: VulnType
    severity: Severity
    status: FindingStatus = FindingStatus.FOUND

    description: str = ""
    impact: str = ""
    steps: list[str] = Field(default_factory=list)
    poc: str = ""
    url: str = ""
    parameter: str = ""

    request: str = ""
    response: str = ""

    confidence: float = 0.0
    estimated_bounty: float = 0.0
    actual_bounty: float = 0.0

    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reported_at: datetime | None = None

    def estimate_bounty(self, program_max: float) -> float:
        low, high = BOUNTY_RANGES.get(self.severity, (0, 0))
        base = (low + high) / 2
        self.estimated_bounty = min(base * self.confidence, program_max)
        return self.estimated_bounty
