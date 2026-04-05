"""Vulnerability analyzer - converts recon data into actionable findings."""
from __future__ import annotations

from ..models import Target, Finding, Severity, VulnType, FindingStatus
from ..utils.logger import log

logger = log("analyzer.vuln")


class VulnAnalyzer:
    """Analyzes recon data and generates findings from patterns."""

    def analyze(self, target: Target) -> list[Finding]:
        """Analyze a target's recon data and produce findings."""
        findings: list[Finding] = []

        findings.extend(self._check_subdomain_takeover(target))
        findings.extend(self._check_exposed_secrets(target))
        findings.extend(self._check_sensitive_endpoints(target))
        findings.extend(self._check_tech_vulns(target))
        findings.extend(self._check_misconfigurations(target))

        # Estimate bounties
        for f in findings:
            f.estimate_bounty(target.max_bounty)

        logger.info(f"Generated {len(findings)} findings for {target.domain}")
        return findings

    def _check_subdomain_takeover(self, target: Target) -> list[Finding]:
        findings = []
        for candidate in target.recon.takeover_candidates:
            parts = candidate.split(" -> ")
            subdomain = parts[0] if parts else candidate
            findings.append(Finding(
                target_id=target.id,
                program_id=target.program_id,
                platform=target.platform,
                title=f"Subdomain Takeover: {subdomain}",
                vuln_type=VulnType.SUBDOMAIN_TAKEOVER,
                severity=Severity.HIGH,
                status=FindingStatus.FOUND,
                description=(
                    f"The subdomain {subdomain} has a dangling DNS record pointing to "
                    f"an unclaimed resource. An attacker can claim this resource and "
                    f"serve malicious content under the target's domain."
                ),
                impact=(
                    "An attacker can serve arbitrary content on the victim's subdomain, "
                    "enabling phishing, cookie theft, and bypassing CSP/CORS policies."
                ),
                steps=[
                    f"1. Observe that {subdomain} has a CNAME pointing to an unclaimed service",
                    "2. Register the service pointed to by the CNAME",
                    "3. Serve content on the subdomain",
                ],
                url=f"https://{subdomain}",
                confidence=0.85,
            ))
        return findings

    def _check_exposed_secrets(self, target: Target) -> list[Finding]:
        findings = []
        for secret in target.recon.secrets:
            sev_map = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM}
            severity = sev_map.get(secret.get("severity", ""), Severity.MEDIUM)
            findings.append(Finding(
                target_id=target.id,
                program_id=target.program_id,
                platform=target.platform,
                title=f"Exposed {secret.get('type', 'Secret')}: {target.domain}",
                vuln_type=VulnType.EXPOSED_SECRETS,
                severity=severity,
                status=FindingStatus.FOUND,
                description=(
                    f"A {secret.get('type', 'secret')} was found exposed in "
                    f"{secret.get('source', 'a public file')}. "
                    f"Value preview: {secret.get('value', 'N/A')}"
                ),
                impact="Exposed credentials can lead to unauthorized access to internal systems and data.",
                steps=[
                    f"1. Navigate to {secret.get('source', 'the affected URL')}",
                    f"2. Search for the {secret.get('type', 'secret')} pattern",
                    f"3. Observe the exposed credential",
                ],
                url=secret.get("source", ""),
                confidence=0.75,
            ))
        return findings

    def _check_sensitive_endpoints(self, target: Target) -> list[Finding]:
        findings = []
        for ep in target.recon.endpoints:
            # Git config exposure
            if "/.git/" in ep.url and ep.status == 200:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Git Repository Exposed: {target.domain}",
                    vuln_type=VulnType.INFO_DISCLOSURE,
                    severity=Severity.HIGH,
                    url=ep.url,
                    description="The .git directory is publicly accessible, potentially exposing source code and secrets.",
                    impact="Full source code disclosure, potential credential exposure.",
                    steps=[f"1. Navigate to {ep.url}", "2. Observe git configuration data"],
                    confidence=0.9,
                ))

            # .env file
            if "/.env" in ep.url and ep.status == 200:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Environment File Exposed: {target.domain}",
                    vuln_type=VulnType.EXPOSED_SECRETS,
                    severity=Severity.CRITICAL,
                    url=ep.url,
                    description="The .env file is publicly accessible, likely containing database credentials, API keys, and secrets.",
                    impact="Full credential disclosure leading to system compromise.",
                    steps=[f"1. Navigate to {ep.url}", "2. Observe environment variables"],
                    confidence=0.85,
                ))

            # Spring Boot Actuator
            if "/actuator" in ep.url and ep.status == 200:
                sev = Severity.HIGH if "env" in ep.url or "heapdump" in ep.url else Severity.MEDIUM
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Spring Actuator Exposed: {ep.url.split('/')[-1]}",
                    vuln_type=VulnType.MISCONFIG,
                    severity=sev,
                    url=ep.url,
                    description="Spring Boot Actuator endpoints are publicly accessible, exposing internal application data.",
                    impact="Information disclosure, potential RCE via heapdump/env endpoints.",
                    steps=[f"1. Navigate to {ep.url}", "2. Observe internal application data"],
                    confidence=0.9,
                ))

            # Swagger/API docs without auth
            if any(x in ep.url.lower() for x in ["swagger", "openapi", "graphql", "graphiql"]) and ep.status == 200:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"API Documentation Exposed: {target.domain}",
                    vuln_type=VulnType.INFO_DISCLOSURE,
                    severity=Severity.LOW,
                    url=ep.url,
                    description="API documentation is publicly accessible without authentication.",
                    impact="Reveals API structure, endpoints, and parameters that aid in further attacks.",
                    steps=[f"1. Navigate to {ep.url}", "2. Browse available API endpoints"],
                    confidence=0.9,
                ))

            # Debug/admin endpoints
            if any(x in ep.url.lower() for x in ["/debug", "/console", "/phpinfo", "/adminer"]) and ep.status == 200:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Debug/Admin Interface Exposed: {target.domain}",
                    vuln_type=VulnType.MISCONFIG,
                    severity=Severity.HIGH,
                    url=ep.url,
                    description="A debug or admin interface is publicly accessible.",
                    impact="Potential remote code execution, information disclosure, or unauthorized admin access.",
                    steps=[f"1. Navigate to {ep.url}", "2. Interact with the debug interface"],
                    confidence=0.8,
                ))

        return findings

    def _check_tech_vulns(self, target: Target) -> list[Finding]:
        findings = []
        for tech in target.recon.techs:
            if tech.cves:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Outdated {tech.name} {tech.version} with known CVEs",
                    vuln_type=VulnType.MISCONFIG,
                    severity=Severity.MEDIUM,
                    description=f"{tech.name} version {tech.version} has known CVEs: {', '.join(tech.cves[:5])}",
                    impact="Known vulnerabilities may be exploitable.",
                    confidence=0.6,
                ))
        return findings

    def _check_misconfigurations(self, target: Target) -> list[Finding]:
        findings = []

        # Check for alive subdomains with different content (potential VHOST issues)
        alive_subs = [s for s in target.recon.subdomains if s.alive]
        for sub in alive_subs:
            # 403 on subdomains = potential access control bypass
            if sub.status_code == 403:
                findings.append(Finding(
                    target_id=target.id,
                    program_id=target.program_id,
                    platform=target.platform,
                    title=f"Forbidden Subdomain (potential bypass): {sub.subdomain}",
                    vuln_type=VulnType.BROKEN_AUTH,
                    severity=Severity.LOW,
                    url=f"https://{sub.subdomain}",
                    description=f"Subdomain {sub.subdomain} returns 403 Forbidden, which may be bypassable.",
                    impact="Potential access to restricted content.",
                    confidence=0.3,
                ))

        return findings
