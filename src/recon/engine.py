"""Recon engine - orchestrates all recon modules for a target."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import dns.resolver

from ..models.target import Target, TargetStatus, ReconData, SubdomainInfo
from ..utils.http_client import HttpClient
from ..utils.logger import log
from .subdomain import SubdomainEnumerator
from .tech_detect import TechDetector
from .secret_finder import SecretFinder
from .takeover import TakeoverChecker
from .wayback import WaybackFetcher
from .endpoint_discovery import EndpointDiscovery

logger = log("recon.engine")


class ReconEngine:
    """Full recon pipeline for a target domain."""

    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient()
        self.subdomains = SubdomainEnumerator(self.http)
        self.tech = TechDetector(self.http)
        self.secrets = SecretFinder(self.http)
        self.takeover = TakeoverChecker(self.http)
        self.wayback = WaybackFetcher(self.http)
        self.endpoints = EndpointDiscovery(self.http)

    async def run(self, target: Target) -> Target:
        """Run full recon on a target. Modifies target in-place and returns it."""
        domain = target.domain
        logger.info(f"Starting full recon on {domain}")
        target.status = TargetStatus.RECON

        # Phase 1: Subdomain enumeration + Wayback (parallel)
        sub_task = self.subdomains.enumerate(domain)
        wayback_task = self.wayback.fetch_urls(domain)
        js_task = self.wayback.find_js_files(domain)

        subs, wayback_urls, js_files = await asyncio.gather(
            sub_task, wayback_task, js_task, return_exceptions=False
        )

        target.recon.subdomains = subs if isinstance(subs, list) else []
        target.recon.wayback_urls = self.wayback.filter_interesting(wayback_urls) if isinstance(wayback_urls, list) else []
        target.recon.js_files = js_files if isinstance(js_files, list) else []

        # Phase 2: DNS resolution + alive check for subdomains
        target.recon.subdomains = await self._resolve_subdomains(target.recon.subdomains, domain)

        # Phase 3: Tech detection + endpoint discovery on main domain (parallel)
        tech_task = self.tech.detect(domain)
        endpoint_task = self.endpoints.discover(domain)

        techs, endpoints = await asyncio.gather(tech_task, endpoint_task, return_exceptions=False)
        target.recon.techs = techs if isinstance(techs, list) else []
        target.recon.endpoints = endpoints if isinstance(endpoints, list) else []

        # Phase 4: Check for subdomain takeover
        cname_pairs = [
            (s.subdomain, s.cname)
            for s in target.recon.subdomains
            if s.cname and not s.alive
        ]
        if cname_pairs:
            takeover_results = await self.takeover.check_batch(cname_pairs[:50])
            target.recon.takeover_candidates = [
                f"{r['subdomain']} -> {r['cname']} ({r['service']})"
                for r in takeover_results
            ]

        # Phase 5: Secret scanning on JS files
        if target.recon.js_files:
            secrets = await self.secrets.scan_js_files(target.recon.js_files[:30])
            target.recon.secrets = secrets

        # Update target metadata
        target.status = TargetStatus.ANALYZING
        target.last_scanned = datetime.now(timezone.utc)
        target.scan_count += 1

        alive_count = sum(1 for s in target.recon.subdomains if s.alive)
        logger.info(
            f"Recon complete for {domain}: "
            f"{len(target.recon.subdomains)} subs ({alive_count} alive), "
            f"{len(target.recon.techs)} techs, "
            f"{len(target.recon.endpoints)} endpoints, "
            f"{len(target.recon.takeover_candidates)} takeover candidates, "
            f"{len(target.recon.secrets)} secrets"
        )
        return target

    async def _resolve_subdomains(self, subs: list[SubdomainInfo], parent_domain: str) -> list[SubdomainInfo]:
        """Resolve DNS for subdomains and check if alive."""
        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 3

        async def resolve_one(sub: SubdomainInfo) -> SubdomainInfo:
            try:
                # A records
                answers = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: resolver.resolve(sub.subdomain, "A")
                )
                sub.ips = [str(r) for r in answers]
            except Exception:
                pass

            try:
                # CNAME
                answers = await asyncio.get_event_loop().run_in_executor(
                    None, lambda: resolver.resolve(sub.subdomain, "CNAME")
                )
                sub.cname = str(answers[0].target).rstrip(".")
            except Exception:
                pass

            # Check if alive via HTTP
            if sub.ips or sub.cname:
                for scheme in ["https", "http"]:
                    try:
                        resp = await self.http.get(f"{scheme}://{sub.subdomain}")
                        sub.alive = True
                        sub.status_code = resp.status_code
                        # Extract title
                        import re
                        title_match = re.search(r'<title>([^<]+)</title>', resp.text[:5000], re.I)
                        if title_match:
                            sub.title = title_match.group(1).strip()[:100]
                        break
                    except Exception:
                        continue

            return sub

        # Resolve in batches to avoid overwhelming DNS
        batch_size = 20
        resolved = []
        for i in range(0, len(subs), batch_size):
            batch = subs[i:i + batch_size]
            results = await asyncio.gather(
                *[resolve_one(s) for s in batch],
                return_exceptions=True,
            )
            resolved.extend([r for r in results if isinstance(r, SubdomainInfo)])
            if i + batch_size < len(subs):
                await asyncio.sleep(0.5)

        return resolved
