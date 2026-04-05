"""Find exposed secrets, API keys, and sensitive data in JS files and responses."""
from __future__ import annotations

import re
from ..utils.http_client import HttpClient
from ..utils.logger import log

logger = log("recon.secrets")

# Patterns that find real money in bug bounties
SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # (pattern, secret_type, severity)
    (r'(?:AKIA|ASIA)[A-Z0-9]{16}', "AWS Access Key", "critical"),
    (r'(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})', "AWS Secret Key", "critical"),
    (r'AIza[0-9A-Za-z\-_]{35}', "Google API Key", "high"),
    (r'ya29\.[0-9A-Za-z\-_]+', "Google OAuth Token", "critical"),
    (r'sk-[a-zA-Z0-9]{20,}', "Stripe/OpenAI Secret Key", "critical"),
    (r'pk_(live|test)_[a-zA-Z0-9]{20,}', "Stripe Publishable Key", "medium"),
    (r'sk_(live|test)_[a-zA-Z0-9]{20,}', "Stripe Secret Key", "critical"),
    (r'ghp_[a-zA-Z0-9]{36}', "GitHub Personal Token", "high"),
    (r'gho_[a-zA-Z0-9]{36}', "GitHub OAuth Token", "high"),
    (r'github_pat_[a-zA-Z0-9_]{80,}', "GitHub Fine-grained Token", "high"),
    (r'glpat-[a-zA-Z0-9\-]{20}', "GitLab Token", "high"),
    (r'xox[bpors]-[a-zA-Z0-9\-]{10,}', "Slack Token", "high"),
    (r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+', "Slack Webhook", "medium"),
    (r'sq0atp-[a-zA-Z0-9\-_]{22}', "Square Access Token", "critical"),
    (r'sqOatp-[a-zA-Z0-9\-_]{22}', "Square OAuth Token", "critical"),
    (r'(?:twilio|TWILIO).*(?:SK|AC)[a-f0-9]{32}', "Twilio Key", "high"),
    (r'SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}', "SendGrid Key", "high"),
    (r'key-[a-zA-Z0-9]{32}', "Mailgun Key", "high"),
    (r'[a-f0-9]{32}-us[0-9]{1,2}', "Mailchimp Key", "medium"),
    (r'sk_live_[a-zA-Z0-9]{24,}', "Stripe Live Secret", "critical"),
    (r'(?:firebase|FIREBASE).*(?:AIza|[a-f0-9]{40})', "Firebase Key", "high"),
    (r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*', "JWT Token", "medium"),
    (r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----', "Private Key", "critical"),
    (r'(?:password|passwd|pwd|secret)\s*[=:]\s*["\']([^"\']{8,})["\']', "Hardcoded Password", "high"),
    (r'(?:api_key|apikey|api-key|apiKey)\s*[=:]\s*["\']([a-zA-Z0-9\-_]{16,})["\']', "Generic API Key", "medium"),
    (r'(?:access_token|auth_token|token)\s*[=:]\s*["\']([a-zA-Z0-9\-_]{20,})["\']', "Auth Token", "high"),
    (r'(?:mongodb|postgres|mysql|redis)://[a-zA-Z0-9\-_]+:[a-zA-Z0-9\-_]+@[^\s"\']+', "Database URL", "critical"),
    (r'(?:smtp|ftp)://[a-zA-Z0-9\-_]+:[a-zA-Z0-9\-_]+@[^\s"\']+', "Service Credentials", "high"),
]


class SecretFinder:
    def __init__(self, http: HttpClient | None = None):
        self.http = http or HttpClient()
        self._compiled = [(re.compile(p, re.I), name, sev) for p, name, sev in SECRET_PATTERNS]

    async def scan_url(self, url: str) -> list[dict[str, str]]:
        """Scan a URL for exposed secrets."""
        try:
            resp = await self.http.get(url)
            return self.scan_text(resp.text, url)
        except Exception as e:
            logger.debug(f"Failed to scan {url}: {e}")
            return []

    def scan_text(self, text: str, source: str = "") -> list[dict[str, str]]:
        """Scan text content for secrets."""
        findings = []
        for pattern, secret_type, severity in self._compiled:
            matches = pattern.findall(text)
            for match in matches:
                value = match if isinstance(match, str) else match[0] if match else ""
                # Avoid false positives
                if len(value) < 8:
                    continue
                if value in ("undefined", "null", "placeholder", "example", "your_key_here"):
                    continue
                findings.append({
                    "type": secret_type,
                    "value": value[:20] + "..." if len(value) > 20 else value,
                    "severity": severity,
                    "source": source,
                })
                logger.info(f"FOUND {severity.upper()} secret: {secret_type} in {source}")
        return findings

    async def scan_js_files(self, js_urls: list[str]) -> list[dict[str, str]]:
        """Scan multiple JS files for secrets."""
        all_secrets: list[dict[str, str]] = []
        for url in js_urls:
            secrets = await self.scan_url(url)
            all_secrets.extend(secrets)
        logger.info(f"Scanned {len(js_urls)} JS files, found {len(all_secrets)} secrets")
        return all_secrets
