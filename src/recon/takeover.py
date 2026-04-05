"""Subdomain takeover detection - one of the most profitable automated findings."""
from __future__ import annotations

import re
from ..utils.http_client import HttpClient
from ..utils.logger import log

logger = log("recon.takeover")

# CNAME targets and their takeover fingerprints
# These are services where dangling CNAME = free money ($500-$3000+)
TAKEOVER_FINGERPRINTS: list[tuple[str, str, str]] = [
    # (cname_pattern, response_fingerprint, service_name)
    (r'\.s3\.amazonaws\.com', "NoSuchBucket", "AWS S3"),
    (r'\.s3-website[.-].*\.amazonaws\.com', "NoSuchBucket", "AWS S3 Website"),
    (r'\.cloudfront\.net', "Bad request", "AWS CloudFront"),
    (r'\.elasticbeanstalk\.com', "NXDOMAIN", "AWS Elastic Beanstalk"),
    (r'\.herokuapp\.com', "No such app", "Heroku"),
    (r'\.herokuapp\.com', "There is no app configured at that hostname", "Heroku"),
    (r'\.ghost\.io', "The thing you were looking for is no longer here", "Ghost"),
    (r'\.myshopify\.com', "Sorry, this shop is currently unavailable", "Shopify"),
    (r'\.tumblr\.com', "There's nothing here", "Tumblr"),
    (r'\.wordpress\.com', "Do you want to register", "WordPress.com"),
    (r'\.zendesk\.com', "Help Center Closed", "Zendesk"),
    (r'\.teamwork\.com', "Oops - We didn't find your site", "Teamwork"),
    (r'\.unbounce\.com', "The requested URL was not found", "Unbounce"),
    (r'\.helpjuice\.com', "We could not find what you're looking for", "Helpjuice"),
    (r'\.helpscoutdocs\.com', "No settings were found for this company", "HelpScout"),
    (r'\.statuspage\.io', "You are being redirected", "StatusPage"),
    (r'\.bitbucket\.io', "Repository not found", "Bitbucket"),
    (r'\.surge\.sh', "project not found", "Surge.sh"),
    (r'\.cargocollective\.com', "404 Not Found", "Cargo Collective"),
    (r'\.feedpress\.me', "The feed has not been found", "FeedPress"),
    (r'\.github\.io', "There isn't a GitHub Pages site here", "GitHub Pages"),
    (r'\.azurewebsites\.net', "404 Web Site not found", "Azure"),
    (r'\.cloudapp\.net', "NXDOMAIN", "Azure Cloud"),
    (r'\.trafficmanager\.net', "NXDOMAIN", "Azure Traffic Manager"),
    (r'\.pantheonsite\.io', "The gods are wise", "Pantheon"),
    (r'\.fly\.dev', "404 Not Found", "Fly.io"),
    (r'\.vercel\.app', "DEPLOYMENT_NOT_FOUND", "Vercel"),
    (r'\.netlify\.app', "Not Found", "Netlify"),
]

# Generic NXDOMAIN indicators
NXDOMAIN_INDICATORS = ["NXDOMAIN", "SERVFAIL", "Name or service not known"]


class TakeoverChecker:
    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient(timeout=10)

    async def check_subdomain(self, subdomain: str, cname: str = "") -> dict | None:
        """Check if a subdomain is vulnerable to takeover.

        Returns finding dict if vulnerable, None otherwise.
        """
        # Check CNAME-based takeover
        if cname:
            for cname_pattern, fingerprint, service in TAKEOVER_FINGERPRINTS:
                if re.search(cname_pattern, cname, re.I):
                    # Verify the fingerprint in the response
                    is_vuln = await self._check_fingerprint(subdomain, fingerprint)
                    if is_vuln:
                        logger.info(f"TAKEOVER FOUND: {subdomain} -> {cname} ({service})")
                        return {
                            "subdomain": subdomain,
                            "cname": cname,
                            "service": service,
                            "fingerprint": fingerprint,
                            "confidence": 0.9,
                        }

        # Check for dangling records (no response)
        is_dangling = await self._check_dangling(subdomain)
        if is_dangling and cname:
            logger.info(f"POTENTIAL TAKEOVER (dangling): {subdomain} -> {cname}")
            return {
                "subdomain": subdomain,
                "cname": cname,
                "service": "unknown",
                "fingerprint": "dangling_cname",
                "confidence": 0.6,
            }

        return None

    async def _check_fingerprint(self, subdomain: str, fingerprint: str) -> bool:
        """Check if the subdomain returns the takeover fingerprint."""
        for scheme in ["https", "http"]:
            try:
                resp = await self.http.get(f"{scheme}://{subdomain}")
                if fingerprint.lower() in resp.text.lower():
                    return True
            except Exception:
                if fingerprint == "NXDOMAIN":
                    return True
        return False

    async def _check_dangling(self, subdomain: str) -> bool:
        """Check if subdomain has no valid response (dangling)."""
        for scheme in ["https", "http"]:
            try:
                await self.http.get(f"{scheme}://{subdomain}")
                return False  # Got a response, not dangling
            except Exception:
                continue
        return True  # No response at all

    async def check_batch(self, subdomains: list[tuple[str, str]]) -> list[dict]:
        """Check a batch of (subdomain, cname) pairs."""
        results = []
        for subdomain, cname in subdomains:
            result = await self.check_subdomain(subdomain, cname)
            if result:
                results.append(result)
        return results
