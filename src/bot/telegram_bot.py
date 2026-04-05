"""Telegram bot for mobile control and monitoring of bug hunting agents.

Commands:
  /start        - Welcome + status
  /status       - Full system status dashboard
  /programs     - Top programs by opportunity score
  /targets      - Top targets being analyzed
  /findings     - Recent findings with bounty estimates
  /hunt         - Start a manual hunt cycle
  /scan <domain> - Scan a specific domain
  /pause        - Pause all agents
  /resume       - Resume agents
  /stats        - Earnings and performance stats
  /config       - View/edit configuration
  /export       - Export findings as text
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application, CommandHandler, CallbackQueryHandler,
    ContextTypes, MessageHandler, filters,
)
from telegram.constants import ParseMode

from ..storage.database import Database
from ..utils.logger import log

if TYPE_CHECKING:
    from ..core.orchestrator import Orchestrator

logger = log("bot")


class TelegramBot:
    def __init__(self, token: str, chat_id: str, db: Database, orchestrator: "Orchestrator | None" = None):
        self.token = token
        self.chat_id = chat_id
        self.db = db
        self.orchestrator = orchestrator
        self.app: Application | None = None
        self._paused = False

    @property
    def is_paused(self) -> bool:
        return self._paused

    async def start(self) -> None:
        """Start the Telegram bot."""
        self.app = Application.builder().token(self.token).build()

        # Register handlers
        handlers = [
            CommandHandler("start", self._cmd_start),
            CommandHandler("status", self._cmd_status),
            CommandHandler("programs", self._cmd_programs),
            CommandHandler("targets", self._cmd_targets),
            CommandHandler("findings", self._cmd_findings),
            CommandHandler("hunt", self._cmd_hunt),
            CommandHandler("scan", self._cmd_scan),
            CommandHandler("pause", self._cmd_pause),
            CommandHandler("resume", self._cmd_resume),
            CommandHandler("stats", self._cmd_stats),
            CommandHandler("export", self._cmd_export),
            CommandHandler("help", self._cmd_help),
            CallbackQueryHandler(self._handle_callback),
        ]
        for h in handlers:
            self.app.add_handler(h)

        await self.app.initialize()
        await self.app.start()
        await self.app.updater.start_polling(drop_pending_updates=True)
        logger.info("Telegram bot started")

    async def stop(self) -> None:
        if self.app:
            await self.app.updater.stop()
            await self.app.stop()
            await self.app.shutdown()

    async def send(self, text: str, parse_mode: str = ParseMode.HTML, reply_markup=None) -> None:
        """Send a message to the configured chat."""
        if self.app and self.chat_id:
            await self.app.bot.send_message(
                chat_id=self.chat_id,
                text=text,
                parse_mode=parse_mode,
                reply_markup=reply_markup,
                disable_web_page_preview=True,
            )

    async def notify_finding(self, title: str, severity: str, bounty: float, url: str) -> None:
        """Send a finding notification."""
        emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}.get(severity, "⚪")
        await self.send(
            f"{emoji} <b>NEW FINDING</b>\n\n"
            f"<b>{title}</b>\n"
            f"Severity: <code>{severity.upper()}</code>\n"
            f"Est. Bounty: <code>${bounty:,.0f}</code>\n"
            f"URL: {url}\n\n"
            f"Use /findings for details"
        )

    async def notify_new_program(self, name: str, platform: str, max_bounty: float, score: float) -> None:
        """Notify about a high-value new program."""
        await self.send(
            f"💰 <b>NEW PROGRAM DETECTED</b>\n\n"
            f"<b>{name}</b>\n"
            f"Platform: {platform}\n"
            f"Max Bounty: <code>${max_bounty:,.0f}</code>\n"
            f"Score: <code>{score:.0f}/100</code>\n\n"
            f"Use /programs for details"
        )

    # --- Command Handlers ---

    async def _cmd_start(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        stats = await self.db.get_stats()
        await update.message.reply_text(
            f"🎯 <b>Bug Bounty Hunter</b>\n\n"
            f"Status: {'⏸ Paused' if self._paused else '🟢 Running'}\n"
            f"Programs: {stats['programs']}\n"
            f"Targets: {stats['targets']}\n"
            f"Findings: {stats['findings']}\n"
            f"Est. Bounty: <code>${stats['estimated_bounty']:,.0f}</code>\n\n"
            f"Type /help for commands",
            parse_mode=ParseMode.HTML,
        )

    async def _cmd_status(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        stats = await self.db.get_stats()
        by_sev = stats.get("by_severity", {})
        orch_status = ""
        if self.orchestrator:
            orch_status = (
                f"\n<b>Agents:</b>\n"
                f"  Platform Monitor: {'⏸' if self._paused else '🟢'}\n"
                f"  Recon Engine: {'⏸' if self._paused else '🟢'}\n"
                f"  Analyzer: {'⏸' if self._paused else '🟢'}\n"
            )
        await update.message.reply_text(
            f"📊 <b>SYSTEM STATUS</b>\n\n"
            f"<b>Status:</b> {'⏸ PAUSED' if self._paused else '🟢 RUNNING'}\n"
            f"{orch_status}\n"
            f"<b>Data:</b>\n"
            f"  Programs: {stats['programs']}\n"
            f"  Targets: {stats['targets']}\n"
            f"  Findings: {stats['findings']}\n\n"
            f"<b>Findings by Severity:</b>\n"
            f"  🔴 Critical: {by_sev.get('critical', 0)}\n"
            f"  🟠 High: {by_sev.get('high', 0)}\n"
            f"  🟡 Medium: {by_sev.get('medium', 0)}\n"
            f"  🔵 Low: {by_sev.get('low', 0)}\n\n"
            f"<b>Bounty:</b>\n"
            f"  Estimated: <code>${stats['estimated_bounty']:,.0f}</code>\n"
            f"  Actual: <code>${stats['actual_bounty']:,.0f}</code>",
            parse_mode=ParseMode.HTML,
        )

    async def _cmd_programs(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        programs = await self.db.get_programs(limit=10)
        if not programs:
            await update.message.reply_text("No programs found yet. Agents are scanning...")
            return

        lines = ["📋 <b>TOP PROGRAMS</b>\n"]
        for i, p in enumerate(programs, 1):
            lines.append(
                f"{i}. <b>{p.name}</b>\n"
                f"   {p.platform} | Max: ${p.max_bounty:,.0f} | Score: {p.opportunity_score:.0f}\n"
                f"   Scope: {len(p.in_scope_assets)} assets | {len(p.wildcard_domains)} wildcards\n"
            )
        await update.message.reply_text("\n".join(lines), parse_mode=ParseMode.HTML)

    async def _cmd_targets(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        targets = await self.db.get_targets(limit=10)
        if not targets:
            await update.message.reply_text("No targets yet. Run /hunt to start scanning.")
            return

        lines = ["🎯 <b>TOP TARGETS</b>\n"]
        for i, t in enumerate(targets, 1):
            status_emoji = {
                "new": "⬜", "recon": "🔄", "analyzing": "🔍",
                "interesting": "⭐", "boring": "💤", "testing": "🧪", "reported": "✅",
            }.get(t.status.value, "❓")
            subs = sum(1 for s in t.recon.subdomains if s.alive)
            lines.append(
                f"{i}. {status_emoji} <b>{t.domain}</b>\n"
                f"   Score: {t.score:.0f} | {t.program_name} ({t.platform})\n"
                f"   Subs: {subs} alive | EPs: {len(t.recon.endpoints)}\n"
            )
        await update.message.reply_text("\n".join(lines), parse_mode=ParseMode.HTML)

    async def _cmd_findings(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        findings = await self.db.get_findings(limit=10)
        if not findings:
            await update.message.reply_text("No findings yet. Agents are hunting...")
            return

        lines = ["🔍 <b>RECENT FINDINGS</b>\n"]
        for f in findings:
            emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(f.severity.value, "⚪")
            status_emoji = {"found": "🆕", "verified": "✅", "reported": "📤", "paid": "💰"}.get(f.status.value, "❓")
            lines.append(
                f"{emoji} <b>{f.title}</b>\n"
                f"   {status_emoji} {f.status.value} | {f.vuln_type.value}\n"
                f"   Confidence: {f.confidence:.0%} | Est: <code>${f.estimated_bounty:,.0f}</code>\n"
            )

        keyboard = [[
            InlineKeyboardButton("Critical Only", callback_data="findings:critical"),
            InlineKeyboardButton("High+", callback_data="findings:high"),
        ]]
        await update.message.reply_text(
            "\n".join(lines),
            parse_mode=ParseMode.HTML,
            reply_markup=InlineKeyboardMarkup(keyboard),
        )

    async def _cmd_hunt(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        if self._paused:
            await update.message.reply_text("⏸ System is paused. Use /resume first.")
            return
        await update.message.reply_text("🚀 Starting manual hunt cycle...")
        if self.orchestrator:
            asyncio.create_task(self.orchestrator.run_cycle())
            await update.message.reply_text("✅ Hunt cycle started. You'll be notified of findings.")
        else:
            await update.message.reply_text("⚠️ Orchestrator not connected.")

    async def _cmd_scan(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        args = ctx.args
        if not args:
            await update.message.reply_text("Usage: /scan <domain>\nExample: /scan example.com")
            return
        domain = args[0].strip()
        await update.message.reply_text(f"🔍 Scanning {domain}...")
        if self.orchestrator:
            asyncio.create_task(self.orchestrator.scan_single(domain))
        else:
            await update.message.reply_text("⚠️ Orchestrator not connected.")

    async def _cmd_pause(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        self._paused = True
        if self.orchestrator:
            self.orchestrator.pause()
        await update.message.reply_text("⏸ All agents paused. Use /resume to continue.")

    async def _cmd_resume(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        self._paused = False
        if self.orchestrator:
            self.orchestrator.resume()
        await update.message.reply_text("▶️ Agents resumed!")

    async def _cmd_stats(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        stats = await self.db.get_stats()
        findings = await self.db.get_findings(status="paid")
        total_earned = sum(f.actual_bounty for f in findings)
        pending = await self.db.get_findings(status="reported")
        pending_amount = sum(f.estimated_bounty for f in pending)

        await update.message.reply_text(
            f"💰 <b>EARNINGS & STATS</b>\n\n"
            f"<b>Revenue:</b>\n"
            f"  Earned: <code>${total_earned:,.0f}</code>\n"
            f"  Pending: <code>${pending_amount:,.0f}</code>\n"
            f"  Pipeline: <code>${stats['estimated_bounty']:,.0f}</code>\n\n"
            f"<b>Activity:</b>\n"
            f"  Programs monitored: {stats['programs']}\n"
            f"  Targets scanned: {stats['targets']}\n"
            f"  Total findings: {stats['findings']}",
            parse_mode=ParseMode.HTML,
        )

    async def _cmd_export(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        findings = await self.db.get_findings(limit=50)
        if not findings:
            await update.message.reply_text("No findings to export.")
            return

        lines = ["BUG BOUNTY HUNTER - FINDINGS EXPORT", f"Date: {datetime.now(timezone.utc).isoformat()}", "=" * 50, ""]
        for f in findings:
            lines.extend([
                f"[{f.severity.value.upper()}] {f.title}",
                f"  Type: {f.vuln_type.value}",
                f"  Status: {f.status.value}",
                f"  URL: {f.url}",
                f"  Confidence: {f.confidence:.0%}",
                f"  Est. Bounty: ${f.estimated_bounty:,.0f}",
                f"  Description: {f.description[:200]}",
                "",
            ])

        text = "\n".join(lines)
        await self.app.bot.send_document(
            chat_id=self.chat_id,
            document=text.encode(),
            filename=f"findings_{datetime.now().strftime('%Y%m%d_%H%M')}.txt",
        )

    async def _cmd_help(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        await update.message.reply_text(
            "🎯 <b>BUG BOUNTY HUNTER - COMMANDS</b>\n\n"
            "<b>Monitoring:</b>\n"
            "/status - System dashboard\n"
            "/programs - Top bounty programs\n"
            "/targets - Active targets\n"
            "/findings - Recent findings\n"
            "/stats - Earnings & performance\n\n"
            "<b>Control:</b>\n"
            "/hunt - Run a hunt cycle now\n"
            "/scan domain - Scan specific domain\n"
            "/pause - Pause all agents\n"
            "/resume - Resume agents\n\n"
            "<b>Data:</b>\n"
            "/export - Export findings to file",
            parse_mode=ParseMode.HTML,
        )

    async def _handle_callback(self, update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
        query = update.callback_query
        await query.answer()
        data = query.data

        if data.startswith("findings:"):
            severity = data.split(":")[1]
            findings = await self.db.get_findings(severity=severity, limit=10)
            if not findings:
                await query.edit_message_text(f"No {severity} findings.")
                return
            lines = [f"🔍 <b>{severity.upper()} FINDINGS</b>\n"]
            for f in findings:
                lines.append(
                    f"• <b>{f.title}</b>\n"
                    f"  Est: <code>${f.estimated_bounty:,.0f}</code> | {f.confidence:.0%}\n"
                )
            await query.edit_message_text("\n".join(lines), parse_mode=ParseMode.HTML)
