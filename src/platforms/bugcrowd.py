"""Bugcrowd scraper."""
from __future__ import annotations

from ..models import BountyProgram, ProgramScope, AssetType
from .base import PlatformScraper


class BugcrowdScraper(PlatformScraper):
    name = "bugcrowd"
    BASE_URL = "https://bugcrowd.com"

    async def fetch_programs(self, page: int = 1, per_page: int = 25) -> list[BountyProgram]:
        """Fetch Bugcrowd programs via their engagements endpoint."""
        try:
            resp = await self.http.get(
                f"{self.BASE_URL}/engagements.json",
                params={
                    "category": "bug_bounty",
                    "sort_by": "promoted",
                    "sort_direction": "desc",
                    "page": page,
                    "limit": per_page,
                },
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                self.logger.error(f"Bugcrowd error {resp.status_code}")
                return []
            return self._parse(resp.json())
        except Exception as e:
            self.logger.error(f"Bugcrowd fetch failed: {e}")
            return []

    def _parse(self, data: dict) -> list[BountyProgram]:
        programs = []
        for eng in data.get("engagements", data.get("data", [])):
            if isinstance(eng, dict):
                attrs = eng.get("attributes", eng)
                # Parse scope/targets
                scopes = []
                for target in attrs.get("targets", attrs.get("target_groups", [])):
                    if isinstance(target, dict):
                        for t in target.get("targets", [target]):
                            uri = t.get("uri", t.get("name", ""))
                            cat = t.get("category", "")
                            atype = AssetType.WILDCARD if "*" in uri else (
                                AssetType.API if "api" in cat.lower() else AssetType.URL
                            )
                            scopes.append(ProgramScope(
                                asset=uri,
                                asset_type=atype,
                                in_scope=True,
                            ))

                handle = attrs.get("code", attrs.get("slug", ""))
                max_reward = 0
                for reward in attrs.get("reward_summary", attrs.get("rewards", [])) or []:
                    if isinstance(reward, dict):
                        max_reward = max(max_reward, float(reward.get("max", reward.get("amount", 0)) or 0))

                if not max_reward:
                    max_reward = float(attrs.get("max_payout", attrs.get("max_reward", 0)) or 0)

                programs.append(BountyProgram(
                    id=attrs.get("uuid", handle),
                    platform="bugcrowd",
                    name=attrs.get("name", attrs.get("title", "")),
                    handle=handle,
                    url=f"{self.BASE_URL}/{handle}",
                    max_bounty=max_reward,
                    scope=scopes,
                    state="open" if attrs.get("status", "open") == "open" else "paused",
                ))
        return programs
