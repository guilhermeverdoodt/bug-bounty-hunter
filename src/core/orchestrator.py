"""24/7 Orchestrator - coordinates all agents and manages the hunt cycle."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ..config import Config
from ..models import BountyProgram, Target
from ..models.target import TargetStatus
from ..platforms import ALL_PLATFORMS
from ..recon.engine import ReconEngine
from ..analyzers.vuln_analyzer import VulnAnalyzer
from ..analyzers.scorer import OpportunityScorer
from ..reports.generator import ReportGenerator
from ..storage.database import Database
from ..utils.http_client import HttpClient
from ..utils.logger import log

if TYPE_CHECKING:
    from ..bot.telegram_bot import TelegramBot

logger = log("orchestrator")


class Orchestrator:
    """Main orchestrator that runs all agents 24/7."""

    def __init__(self, config: Config, db: Database, bot: "TelegramBot | None" = None):
        self.config = config
        self.db = db
        self.bot = bot
        self.http = HttpClient(
            rate_limit=config.rate_limit,
            timeout=config.request_timeout,
        )
        self.recon = ReconEngine(self.http)
        self.analyzer = VulnAnalyzer()
        self.scorer = OpportunityScorer()
        self.reporter = ReportGenerator()
        self._paused = False
        self._running = False
        self._tasks: list[asyncio.Task] = []

    def pause(self) -> None:
        self._paused = True
        logger.info("Orchestrator paused")

    def resume(self) -> None:
        self._paused = False
        logger.info("Orchestrator resumed")

    async def start(self) -> None:
        """Start all scheduled agents."""
        self._running = True
        logger.info("Starting orchestrator - 24/7 autonomous hunting")

        self._tasks = [
            asyncio.create_task(self._platform_loop(), name="platform_monitor"),
            asyncio.create_task(self._recon_loop(), name="recon_engine"),
            asyncio.create_task(self._analysis_loop(), name="analyzer"),
        ]

        # Initial run
        await self.run_cycle()

        # Wait for all tasks
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def stop(self) -> None:
        self._running = False
        for task in self._tasks:
            task.cancel()
        await self.http.close()
        logger.info("Orchestrator stopped")

    async def run_cycle(self) -> None:
        """Run one full hunt cycle: platforms -> recon -> analyze."""
        logger.info("=== Starting hunt cycle ===")
        try:
            await self._scan_platforms()
            await self._run_recon()
            await self._run_analysis()
            logger.info("=== Hunt cycle complete ===")
        except Exception as e:
            logger.error(f"Hunt cycle error: {e}")

    async def scan_single(self, domain: str) -> None:
        """Scan a single domain (triggered from Telegram /scan)."""
        logger.info(f"Manual scan: {domain}")
        target = Target(
            program_id="manual",
            program_name="Manual Scan",
            platform="manual",
            domain=domain,
        )
        target = await self.recon.run(target)
        findings = self.analyzer.analyze(target)

        self.scorer.score_target(target)
        await self.db.upsert_target(target)

        for finding in findings:
            await self.db.add_finding(finding)
            if self.bot and finding.confidence >= 0.5:
                await self.bot.notify_finding(
                    finding.title, finding.severity.value,
                    finding.estimated_bounty, finding.url,
                )

        if self.bot:
            await self.bot.send(
                f"✅ Scan complete: <b>{domain}</b>\n"
                f"Subdomains: {len(target.recon.subdomains)}\n"
                f"Endpoints: {len(target.recon.endpoints)}\n"
                f"Findings: {len(findings)}\n"
                f"Score: {target.score:.0f}/100",
            )

    # --- Internal Loops ---

    async def _platform_loop(self) -> None:
        """Periodically scan platforms for new programs."""
        while self._running:
            if not self._paused:
                await self._scan_platforms()
            await asyncio.sleep(self.config.platform_interval * 60)

    async def _recon_loop(self) -> None:
        """Periodically run recon on pending targets."""
        while self._running:
            if not self._paused:
                await self._run_recon()
            await asyncio.sleep(self.config.recon_interval * 60)

    async def _analysis_loop(self) -> None:
        """Periodically analyze recon results."""
        while self._running:
            if not self._paused:
                await self._run_analysis()
            await asyncio.sleep(self.config.analysis_interval * 60)

    async def _scan_platforms(self) -> None:
        """Scan all platforms for programs."""
        logger.info("Scanning platforms for programs...")
        existing = await self.db.get_programs(limit=10000)
        known_ids = {p.id for p in existing}

        for platform_name, scraper_cls in ALL_PLATFORMS.items():
            platform_cfg = {
                "hackerone": (self.config.hackerone_api_key, self.config.hackerone_username),
                "bugcrowd": (self.config.bugcrowd_api_key, ""),
                "intigriti": (self.config.intigriti_api_key, ""),
            }
            api_key, username = platform_cfg.get(platform_name, ("", ""))
            scraper = scraper_cls(http=self.http, api_key=api_key, username=username)

            try:
                programs = await scraper.fetch_all(max_pages=5)
                new_count = 0

                for program in programs:
                    self.scorer.score_program(program)
                    is_new = await self.db.upsert_program(program)

                    if is_new and program.opportunity_score >= 40:
                        new_count += 1
                        # Create targets from scope
                        await self._create_targets(program)
                        if self.bot:
                            await self.bot.notify_new_program(
                                program.name, program.platform,
                                program.max_bounty, program.opportunity_score,
                            )

                logger.info(f"{platform_name}: {len(programs)} programs, {new_count} new high-value")
                await self.db.log_scan("platform", platform_name, "", f"{len(programs)} total, {new_count} new")
            except Exception as e:
                logger.error(f"Platform scan error ({platform_name}): {e}")

    async def _create_targets(self, program: BountyProgram) -> None:
        """Create targets from a program's in-scope assets."""
        for scope in program.in_scope_assets:
            domain = scope.asset.replace("*.", "").replace("https://", "").replace("http://", "").strip("/")
            if not domain or "." not in domain:
                continue
            target = Target(
                program_id=program.id,
                program_name=program.name,
                platform=program.platform,
                domain=domain,
                asset_type=scope.asset_type.value,
                max_bounty=program.max_bounty,
            )
            await self.db.upsert_target(target)

    async def _run_recon(self) -> None:
        """Run recon on pending targets."""
        targets = await self.db.get_targets_for_recon(limit=10)
        if not targets:
            logger.info("No targets pending recon")
            return

        logger.info(f"Running recon on {len(targets)} targets")
        for target in targets:
            try:
                target = await self.recon.run(target)
                self.scorer.score_target(target)
                await self.db.upsert_target(target)
                await self.db.log_scan("recon", "full_recon", target.domain, f"score={target.score:.0f}")
                logger.info(f"Recon done: {target.domain} (score: {target.score:.0f})")
            except Exception as e:
                logger.error(f"Recon error for {target.domain}: {e}")

    async def _run_analysis(self) -> None:
        """Analyze targets with completed recon."""
        targets = await self.db.get_targets(status="analyzing", limit=20)
        if not targets:
            return

        logger.info(f"Analyzing {len(targets)} targets")
        total_findings = 0

        for target in targets:
            findings = self.analyzer.analyze(target)
            for finding in findings:
                await self.db.add_finding(finding)
                total_findings += 1

                # Notify on high-confidence, high-severity findings
                if self.bot and finding.confidence >= 0.6 and finding.severity.value in ("critical", "high"):
                    await self.bot.notify_finding(
                        finding.title, finding.severity.value,
                        finding.estimated_bounty, finding.url,
                    )

            # Update target status
            if findings:
                target.status = TargetStatus.INTERESTING
            else:
                target.status = TargetStatus.BORING
            await self.db.upsert_target(target)

        logger.info(f"Analysis complete: {total_findings} findings from {len(targets)} targets")
        await self.db.log_scan("analyzer", "batch_analysis", "", f"{total_findings} findings")
