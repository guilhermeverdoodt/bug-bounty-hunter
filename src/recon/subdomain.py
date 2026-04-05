"""Passive subdomain enumeration using multiple free sources."""
from __future__ import annotations

import asyncio
from ..utils.http_client import HttpClient
from ..utils.logger import log
from ..models.target import SubdomainInfo

logger = log("recon.subdomain")


class SubdomainEnumerator:
    """Discovers subdomains using passive OSINT sources (no active scanning)."""

    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient(rate_limit=3.0)

    async def enumerate(self, domain: str, max_results: int = 500) -> list[SubdomainInfo]:
        """Run all passive sources concurrently."""
        logger.info(f"Enumerating subdomains for {domain}")
        tasks = [
            self._crtsh(domain),
            self._alienvault(domain),
            self._urlscan(domain),
            self._hackertarget(domain),
            self._rapiddns(domain),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_subs: set[str] = set()
        for result in results:
            if isinstance(result, list):
                all_subs.update(result)
            elif isinstance(result, Exception):
                logger.debug(f"Source failed: {result}")

        # Deduplicate and clean
        subs = sorted(all_subs)[:max_results]
        logger.info(f"Found {len(subs)} unique subdomains for {domain}")
        return [SubdomainInfo(subdomain=s) for s in subs]

    async def _crtsh(self, domain: str) -> list[str]:
        """Certificate Transparency logs via crt.sh."""
        try:
            resp = await self.http.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                headers={"Accept": "application/json"},
            )
            if resp.status_code != 200:
                return []
            subs = set()
            for entry in resp.json():
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(f".{domain}") or line == domain:
                        if not line.startswith("*"):
                            subs.add(line)
            return list(subs)
        except Exception as e:
            logger.debug(f"crt.sh failed: {e}")
            return []

    async def _alienvault(self, domain: str) -> list[str]:
        """AlienVault OTX passive DNS."""
        try:
            resp = await self.http.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            )
            if resp.status_code != 200:
                return []
            subs = set()
            for record in resp.json().get("passive_dns", []):
                hostname = record.get("hostname", "").lower()
                if hostname.endswith(f".{domain}"):
                    subs.add(hostname)
            return list(subs)
        except Exception as e:
            logger.debug(f"AlienVault failed: {e}")
            return []

    async def _urlscan(self, domain: str) -> list[str]:
        """urlscan.io search."""
        try:
            resp = await self.http.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100",
            )
            if resp.status_code != 200:
                return []
            subs = set()
            for result in resp.json().get("results", []):
                page = result.get("page", {})
                host = page.get("domain", "").lower()
                if host.endswith(f".{domain}"):
                    subs.add(host)
            return list(subs)
        except Exception as e:
            logger.debug(f"urlscan failed: {e}")
            return []

    async def _hackertarget(self, domain: str) -> list[str]:
        """HackerTarget subdomain finder."""
        try:
            resp = await self.http.get(
                f"https://api.hackertarget.com/hostsearch/?q={domain}",
            )
            if resp.status_code != 200 or "error" in resp.text.lower():
                return []
            subs = set()
            for line in resp.text.strip().split("\n"):
                parts = line.split(",")
                if parts and parts[0].strip().endswith(f".{domain}"):
                    subs.add(parts[0].strip().lower())
            return list(subs)
        except Exception as e:
            logger.debug(f"HackerTarget failed: {e}")
            return []

    async def _rapiddns(self, domain: str) -> list[str]:
        """RapidDNS subdomain search."""
        try:
            resp = await self.http.get(f"https://rapiddns.io/subdomain/{domain}?full=1")
            if resp.status_code != 200:
                return []
            import re
            subs = set()
            for match in re.findall(r'<td>([a-zA-Z0-9\.\-]+\.' + re.escape(domain) + r')</td>', resp.text):
                subs.add(match.lower())
            return list(subs)
        except Exception as e:
            logger.debug(f"RapidDNS failed: {e}")
            return []
