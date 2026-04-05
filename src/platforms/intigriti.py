"""Intigriti scraper."""
from __future__ import annotations

from ..models import BountyProgram, ProgramScope, AssetType
from .base import PlatformScraper


class IntigritiScraper(PlatformScraper):
    name = "intigriti"
    API_URL = "https://api.intigriti.com/core/public"

    async def fetch_programs(self, page: int = 1, per_page: int = 25) -> list[BountyProgram]:
        try:
            resp = await self.http.get(
                f"{self.API_URL}/programs",
                params={"limit": per_page, "offset": (page - 1) * per_page},
                headers={
                    "Accept": "application/json",
                    **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}),
                },
            )
            if resp.status_code != 200:
                self.logger.error(f"Intigriti error {resp.status_code}")
                return []
            return self._parse(resp.json())
        except Exception as e:
            self.logger.error(f"Intigriti fetch failed: {e}")
            return []

    def _parse(self, data: list | dict) -> list[BountyProgram]:
        items = data if isinstance(data, list) else data.get("records", data.get("data", []))
        programs = []
        for item in items:
            scopes = []
            for domain in item.get("domains", item.get("scope", [])):
                if isinstance(domain, dict):
                    endpoint = domain.get("endpoint", domain.get("domain", ""))
                    dtype = domain.get("type", {})
                    type_name = dtype.get("value", "") if isinstance(dtype, dict) else str(dtype)
                    atype = AssetType.WILDCARD if "*" in endpoint else (
                        AssetType.API if "api" in type_name.lower() else AssetType.URL
                    )
                    scopes.append(ProgramScope(
                        asset=endpoint,
                        asset_type=atype,
                        in_scope=True,
                    ))

            # Bounty ranges
            max_bounty = 0
            bounty_info = item.get("maxBounty", item.get("max_bounty", {}))
            if isinstance(bounty_info, dict):
                max_bounty = float(bounty_info.get("value", 0) or 0)
            elif isinstance(bounty_info, (int, float)):
                max_bounty = float(bounty_info)

            min_bounty = 0
            min_info = item.get("minBounty", item.get("min_bounty", {}))
            if isinstance(min_info, dict):
                min_bounty = float(min_info.get("value", 0) or 0)
            elif isinstance(min_info, (int, float)):
                min_bounty = float(min_info)

            handle = item.get("handle", item.get("companyHandle", ""))
            programs.append(BountyProgram(
                id=item.get("programId", item.get("id", handle)),
                platform="intigriti",
                name=item.get("name", item.get("companyName", "")),
                handle=handle,
                url=f"https://app.intigriti.com/programs/{handle}",
                min_bounty=min_bounty,
                max_bounty=max_bounty,
                scope=scopes,
                state="open",
            ))
        return programs
