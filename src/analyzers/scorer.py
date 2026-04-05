"""Opportunity scorer - ranks programs and targets by profit potential."""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from ..models import BountyProgram, Target
from ..utils.logger import log

logger = log("analyzer.scorer")


class OpportunityScorer:
    """Scores programs and targets to maximize ROI.

    Strategy: Focus on programs with:
    - High bounties + low competition = best ROI
    - New programs (less picked over)
    - Wildcard scopes (huge attack surface)
    - Fast response times (get paid faster)
    """

    def score_program(self, program: BountyProgram) -> float:
        """Score a program 0-100. Higher = more profitable opportunity."""
        score = 0.0

        # Bounty potential (0-30 points)
        if program.max_bounty >= 10000:
            score += 30
        elif program.max_bounty >= 5000:
            score += 25
        elif program.max_bounty >= 1000:
            score += 20
        elif program.max_bounty >= 500:
            score += 12
        elif program.max_bounty >= 100:
            score += 5

        # Scope size (0-25 points) - more scope = more targets = more findings
        scope_count = len(program.in_scope_assets)
        wildcards = len(program.wildcard_domains)

        if wildcards >= 3:
            score += 25
        elif wildcards >= 1:
            score += 20
        elif scope_count >= 10:
            score += 15
        elif scope_count >= 5:
            score += 10
        elif scope_count >= 1:
            score += 5

        # Freshness (0-20 points) - new programs = less competition
        if program.launched_at:
            age = (datetime.now(timezone.utc) - program.launched_at).days
            if age <= 7:
                score += 20
            elif age <= 14:
                score += 17
            elif age <= 30:
                score += 14
            elif age <= 90:
                score += 8
            elif age <= 180:
                score += 4
        elif program.is_new:
            score += 18

        # Response time (0-15 points) - fast response = get paid faster
        if 0 < program.response_time_hours <= 24:
            score += 15
        elif program.response_time_hours <= 72:
            score += 10
        elif program.response_time_hours <= 168:
            score += 5

        # Competition (0-10 points)
        if program.reports_resolved == 0:
            score += 10  # Brand new, no reports yet
        elif program.reports_resolved < 50:
            score += 8
        elif program.reports_resolved < 200:
            score += 5
        elif program.reports_resolved < 500:
            score += 2

        program.opportunity_score = min(score, 100)
        return program.opportunity_score

    def score_target(self, target: Target) -> float:
        """Score a target 0-100 based on recon findings."""
        score = 0.0

        recon = target.recon

        # Subdomain takeover candidates (instant money)
        if recon.takeover_candidates:
            score += 30

        # Exposed secrets (high payout)
        if recon.secrets:
            critical = sum(1 for s in recon.secrets if s.get("severity") == "critical")
            high = sum(1 for s in recon.secrets if s.get("severity") == "high")
            score += min(critical * 15 + high * 8, 25)

        # Interesting endpoints
        sensitive_eps = [e for e in recon.endpoints if e.status == 200 and any(
            x in e.url.lower() for x in [".env", ".git", "actuator", "debug", "admin", "console"]
        )]
        score += min(len(sensitive_eps) * 8, 20)

        # Large attack surface
        alive = sum(1 for s in recon.subdomains if s.alive)
        if alive >= 50:
            score += 10
        elif alive >= 20:
            score += 7
        elif alive >= 5:
            score += 4

        # Tech stack with known issues
        risky_techs = [t for t in recon.techs if t.cves or t.category in ("cms", "framework")]
        score += min(len(risky_techs) * 3, 10)

        # Wayback interesting URLs
        if len(recon.wayback_urls) > 50:
            score += 5

        target.score = min(score, 100)
        return target.score

    def rank_programs(self, programs: list[BountyProgram]) -> list[BountyProgram]:
        """Score and sort programs by opportunity."""
        for p in programs:
            self.score_program(p)
        programs.sort(key=lambda p: p.opportunity_score, reverse=True)
        return programs

    def rank_targets(self, targets: list[Target]) -> list[Target]:
        """Score and sort targets by potential."""
        for t in targets:
            self.score_target(t)
        targets.sort(key=lambda t: t.score, reverse=True)
        return targets
