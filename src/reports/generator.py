"""Generate professional bug bounty reports ready for submission."""
from __future__ import annotations

from datetime import datetime, timezone
from ..models import Finding, Severity


class ReportGenerator:
    """Generates platform-ready bug bounty reports."""

    def generate(self, finding: Finding, program_name: str = "") -> str:
        """Generate a full report for a finding."""
        sev_label = finding.severity.value.upper()

        report = f"""## {finding.title}

**Severity:** {sev_label}
**Vulnerability Type:** {finding.vuln_type.value.replace('_', ' ').title()}
**Affected URL:** {finding.url}
{f"**Affected Parameter:** {finding.parameter}" if finding.parameter else ""}

---

### Summary

{finding.description}

### Impact

{finding.impact}

### Steps to Reproduce

{self._format_steps(finding.steps)}

{self._format_poc(finding)}

### Suggested Fix

{self._suggest_fix(finding)}

---

*Found by automated reconnaissance - verified with confidence {finding.confidence:.0%}*
"""
        return report.strip()

    def generate_batch_summary(self, findings: list[Finding]) -> str:
        """Generate a summary of multiple findings."""
        if not findings:
            return "No findings to report."

        total_bounty = sum(f.estimated_bounty for f in findings)
        by_severity = {}
        for f in findings:
            by_severity.setdefault(f.severity.value, []).append(f)

        lines = [
            f"# Bug Bounty Findings Summary",
            f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            f"**Total Findings:** {len(findings)}",
            f"**Estimated Bounty:** ${total_bounty:,.0f}",
            "",
            "## By Severity",
            "",
        ]

        for sev in ["critical", "high", "medium", "low", "info"]:
            items = by_severity.get(sev, [])
            if items:
                lines.append(f"### {sev.upper()} ({len(items)})")
                for f in items:
                    lines.append(f"- **{f.title}** - Est. ${f.estimated_bounty:,.0f} ({f.confidence:.0%} conf)")
                lines.append("")

        return "\n".join(lines)

    @staticmethod
    def _format_steps(steps: list[str]) -> str:
        if not steps:
            return "1. Navigate to the affected URL\n2. Observe the vulnerability"
        return "\n".join(steps)

    @staticmethod
    def _format_poc(finding: Finding) -> str:
        parts = []
        if finding.poc:
            parts.append(f"### Proof of Concept\n\n```\n{finding.poc}\n```")
        if finding.request:
            parts.append(f"### HTTP Request\n\n```http\n{finding.request}\n```")
        if finding.response:
            parts.append(f"### HTTP Response\n\n```http\n{finding.response[:2000]}\n```")
        return "\n\n".join(parts) if parts else ""

    @staticmethod
    def _suggest_fix(finding: Finding) -> str:
        fixes = {
            "subdomain_takeover": "Remove the dangling DNS record or claim the associated service resource.",
            "exposed_secrets": "Rotate the exposed credentials immediately. Remove the secret from public-facing code/files. Use environment variables or a secrets manager.",
            "info_disclosure": "Restrict access to sensitive files and endpoints. Ensure debug/development endpoints are disabled in production.",
            "misconfiguration": "Review server configuration and disable unnecessary features, debug endpoints, and default pages in production.",
            "open_redirect": "Validate and whitelist redirect URLs. Do not use user-controlled input for redirect destinations.",
            "cors_misconfig": "Restrict Access-Control-Allow-Origin to specific trusted domains. Never reflect the Origin header or use wildcard with credentials.",
            "broken_auth": "Implement proper access control. Ensure all endpoints verify authentication and authorization.",
            "xss": "Sanitize and encode all user input. Implement Content-Security-Policy headers.",
            "sql_injection": "Use parameterized queries/prepared statements. Never concatenate user input into SQL queries.",
            "ssrf": "Validate and whitelist URLs. Block internal/private IP ranges. Use a URL parser to prevent bypasses.",
            "idor": "Implement proper authorization checks. Do not rely on sequential/predictable identifiers.",
        }
        return fixes.get(finding.vuln_type.value, "Review and fix the identified vulnerability according to security best practices.")
