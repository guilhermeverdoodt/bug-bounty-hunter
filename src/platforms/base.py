"""Base platform scraper."""
from __future__ import annotations

import abc

from ..models import BountyProgram
from ..utils.http_client import HttpClient
from ..utils.logger import log


class PlatformScraper(abc.ABC):
    name: str = "unknown"

    def __init__(self, http: HttpClient | None = None, api_key: str = "", username: str = ""):
        self.http = http or HttpClient()
        self.api_key = api_key
        self.username = username
        self.logger = log(f"platform.{self.name}")

    @abc.abstractmethod
    async def fetch_programs(self, page: int = 1, per_page: int = 25) -> list[BountyProgram]:
        ...

    async def fetch_all(self, max_pages: int = 10, per_page: int = 25) -> list[BountyProgram]:
        all_programs: list[BountyProgram] = []
        for page in range(1, max_pages + 1):
            batch = await self.fetch_programs(page=page, per_page=per_page)
            if not batch:
                break
            all_programs.extend(batch)
            self.logger.info(f"Page {page}: +{len(batch)} programs (total {len(all_programs)})")
        return all_programs

    async def find_new(self, known_ids: set[str]) -> list[BountyProgram]:
        programs = await self.fetch_all()
        new = [p for p in programs if p.id not in known_ids]
        for p in new:
            p.is_new = True
        self.logger.info(f"Found {len(new)} new programs out of {len(programs)}")
        return new
