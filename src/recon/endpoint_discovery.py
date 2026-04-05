"""Endpoint discovery - find hidden APIs, admin panels, interesting paths."""
from __future__ import annotations

import asyncio
import re
from ..utils.http_client import HttpClient
from ..utils.logger import log
from ..models.target import EndpointInfo

logger = log("recon.endpoints")

# Common paths worth checking (high ROI for bug bounties)
DISCOVERY_PATHS = [
    # API docs (info disclosure, often leads to auth bypass)
    "/api", "/api/v1", "/api/v2", "/api/docs", "/api/swagger",
    "/swagger.json", "/swagger-ui.html", "/openapi.json",
    "/graphql", "/graphql/console", "/graphiql",
    "/docs", "/redoc",

    # Admin panels
    "/admin", "/administrator", "/admin/login",
    "/dashboard", "/manage", "/portal",
    "/wp-admin", "/wp-login.php",

    # Debug/dev endpoints
    "/debug", "/debug/vars", "/debug/pprof",
    "/.env", "/.git/config", "/.git/HEAD",
    "/config.json", "/config.yaml", "/config.xml",
    "/server-status", "/server-info",
    "/.well-known/security.txt",

    # Spring Boot Actuator
    "/actuator", "/actuator/env", "/actuator/health",
    "/actuator/configprops", "/actuator/mappings",
    "/actuator/heapdump", "/actuator/threaddump",

    # Common frameworks
    "/elmah.axd", "/trace.axd",  # ASP.NET
    "/phpinfo.php", "/info.php",  # PHP
    "/console", "/jmx-console",  # Java
    "/kibana", "/elasticsearch",  # ELK

    # Data exposure
    "/robots.txt", "/sitemap.xml",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/.htaccess", "/.htpasswd",
    "/backup", "/dump", "/export",
    "/db", "/database",

    # Auth endpoints (IDOR, auth bypass targets)
    "/login", "/signup", "/register",
    "/forgot-password", "/reset-password",
    "/oauth/authorize", "/oauth/token",
    "/auth/callback", "/sso",
    "/api/users", "/api/user/me",
]


class EndpointDiscovery:
    def __init__(self, http: HttpClient | None = None, concurrency: int = 10):
        self.http = http or HttpClient(rate_limit=10.0, timeout=8)
        self._sem = asyncio.Semaphore(concurrency)

    async def discover(self, base_url: str) -> list[EndpointInfo]:
        """Check common paths on a target."""
        if not base_url.startswith("http"):
            base_url = f"https://{base_url}"
        base_url = base_url.rstrip("/")

        logger.info(f"Discovering endpoints on {base_url}")

        tasks = [self._check_path(base_url, path) for path in DISCOVERY_PATHS]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        endpoints = [r for r in results if isinstance(r, EndpointInfo)]
        logger.info(f"Found {len(endpoints)} live endpoints on {base_url}")
        return endpoints

    async def _check_path(self, base_url: str, path: str) -> EndpointInfo | None:
        async with self._sem:
            url = f"{base_url}{path}"
            try:
                resp = await self.http.get(url)
                # Only interesting if not a generic 404
                if resp.status_code == 404:
                    return None
                if resp.status_code in (200, 301, 302, 401, 403, 500):
                    ct = resp.headers.get("content-type", "")
                    has_inputs = bool(re.search(r'<input|<form|<textarea', resp.text[:5000], re.I))
                    has_upload = bool(re.search(r'type=["\']file["\']|multipart', resp.text[:5000], re.I))
                    has_auth = resp.status_code in (401, 403) or bool(
                        re.search(r'login|password|authenticate', resp.text[:5000], re.I)
                    )
                    return EndpointInfo(
                        url=url,
                        status=resp.status_code,
                        content_type=ct.split(";")[0] if ct else "",
                        has_inputs=has_inputs,
                        has_upload=has_upload,
                        has_auth=has_auth,
                    )
            except Exception:
                pass
            return None

    async def extract_links(self, url: str) -> list[str]:
        """Extract all links from a page."""
        try:
            resp = await self.http.get(url)
            links = set()
            for match in re.finditer(r'(?:href|src|action)=["\']([^"\']+)["\']', resp.text):
                link = match.group(1)
                if link.startswith("/"):
                    base = re.match(r'(https?://[^/]+)', url)
                    if base:
                        link = base.group(1) + link
                if link.startswith("http"):
                    links.add(link)
            return list(links)
        except Exception:
            return []
