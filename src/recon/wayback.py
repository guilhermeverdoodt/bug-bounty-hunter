"""Wayback Machine URL fetcher - finds hidden endpoints, old APIs, forgotten pages."""
from __future__ import annotations

import re
from ..utils.http_client import HttpClient
from ..utils.logger import log

logger = log("recon.wayback")

# Interesting file extensions for bug hunting
INTERESTING_EXTENSIONS = {
    ".json", ".xml", ".yaml", ".yml", ".toml", ".conf", ".config",
    ".env", ".bak", ".old", ".backup", ".sql", ".db", ".log",
    ".txt", ".csv", ".key", ".pem", ".p12", ".pfx",
    ".php", ".asp", ".aspx", ".jsp", ".cgi",
    ".zip", ".tar", ".gz", ".rar",
    ".wsdl", ".wadl", ".graphql",
}

# URL patterns that often have vulns
INTERESTING_PATTERNS = [
    r'/api/', r'/v1/', r'/v2/', r'/v3/',
    r'/admin', r'/login', r'/auth', r'/oauth',
    r'/upload', r'/file', r'/download',
    r'/debug', r'/test', r'/staging', r'/dev',
    r'/graphql', r'/swagger', r'/docs/api',
    r'/internal', r'/private', r'/secret',
    r'/backup', r'/dump', r'/export',
    r'/wp-admin', r'/wp-json', r'/xmlrpc',
    r'/\.git', r'/\.env', r'/\.config',
    r'/phpmyadmin', r'/adminer', r'/console',
    r'/actuator', r'/health', r'/metrics',
    r'/trace', r'/info', r'/beans',
    r'\?(.*=)', # URLs with parameters
]


class WaybackFetcher:
    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient(rate_limit=2.0, timeout=30)

    async def fetch_urls(self, domain: str, limit: int = 5000) -> list[str]:
        """Get historical URLs from Wayback Machine."""
        logger.info(f"Fetching Wayback URLs for {domain}")
        try:
            resp = await self.http.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{domain}/*",
                    "output": "text",
                    "fl": "original",
                    "collapse": "urlkey",
                    "limit": limit,
                },
            )
            if resp.status_code != 200:
                return []
            urls = list(set(resp.text.strip().split("\n")))
            logger.info(f"Got {len(urls)} Wayback URLs for {domain}")
            return urls
        except Exception as e:
            logger.debug(f"Wayback failed: {e}")
            return []

    def filter_interesting(self, urls: list[str]) -> list[str]:
        """Filter URLs to only interesting ones for bug hunting."""
        interesting = []
        seen = set()

        for url in urls:
            # Deduplicate by path (ignore query params for dedup)
            path = url.split("?")[0].lower()
            if path in seen:
                continue
            seen.add(path)

            # Check extension
            for ext in INTERESTING_EXTENSIONS:
                if path.endswith(ext):
                    interesting.append(url)
                    break
            else:
                # Check patterns
                for pattern in INTERESTING_PATTERNS:
                    if re.search(pattern, url, re.I):
                        interesting.append(url)
                        break

        logger.info(f"Filtered {len(interesting)} interesting URLs from {len(urls)}")
        return interesting

    async def find_js_files(self, domain: str) -> list[str]:
        """Find JavaScript files via Wayback - great for secret hunting."""
        try:
            resp = await self.http.get(
                "https://web.archive.org/cdx/search/cdx",
                params={
                    "url": f"*.{domain}/*.js",
                    "output": "text",
                    "fl": "original",
                    "collapse": "urlkey",
                    "limit": 500,
                },
            )
            if resp.status_code != 200:
                return []
            urls = list(set(resp.text.strip().split("\n")))
            # Return live URLs, not wayback cached
            live_urls = []
            for url in urls:
                if url.startswith("http"):
                    live_urls.append(url)
            logger.info(f"Found {len(live_urls)} JS files for {domain}")
            return live_urls
        except Exception as e:
            logger.debug(f"Wayback JS search failed: {e}")
            return []
