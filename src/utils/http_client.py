"""Rate-limited async HTTP client."""
from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from .logger import log

logger = log("http")

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
]


class HttpClient:
    def __init__(self, rate_limit: float = 5.0, timeout: int = 15, max_retries: int = 3):
        self._interval = 1.0 / rate_limit if rate_limit > 0 else 0
        self._last_req = 0.0
        self._sem = asyncio.Semaphore(20)
        self._timeout = timeout
        self._retries = max_retries
        self._ua_idx = 0
        self._client: httpx.AsyncClient | None = None

    def _ua(self) -> str:
        ua = _USER_AGENTS[self._ua_idx % len(_USER_AGENTS)]
        self._ua_idx += 1
        return ua

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self._timeout, follow_redirects=True)
        return self._client

    async def request(self, method: str, url: str, headers: dict | None = None, **kwargs: Any) -> httpx.Response:
        async with self._sem:
            # Rate limit
            now = time.monotonic()
            wait = self._interval - (now - self._last_req)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_req = time.monotonic()

            client = await self._ensure_client()
            h = {"User-Agent": self._ua()}
            if headers:
                h.update(headers)

            last_err = None
            for attempt in range(self._retries):
                try:
                    return await client.request(method, url, headers=h, **kwargs)
                except (httpx.TimeoutException, httpx.ConnectError) as e:
                    last_err = e
                    await asyncio.sleep(2 ** attempt)
                    logger.warning(f"{method} {url} failed attempt {attempt + 1}: {e}")
            raise last_err  # type: ignore

    async def get(self, url: str, **kw: Any) -> httpx.Response:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw: Any) -> httpx.Response:
        return await self.request("POST", url, **kw)

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
