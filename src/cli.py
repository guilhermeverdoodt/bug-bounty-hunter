"""CLI entry point for Bug Bounty Hunter."""
from __future__ import annotations

import asyncio
import sys

import typer
from rich.console import Console
from rich.table import Table

from .config import Config

app = typer.Typer(name="bh", help="Bug Bounty Hunter - Autonomous bug bounty hunting agents")
console = Console()


@app.command()
def run(
    no_bot: bool = typer.Option(False, "--no-bot", help="Run without Telegram bot"),
):
    """Start the full autonomous hunting system (24/7)."""
    config = Config.from_env()
    if not no_bot and not config.telegram_token:
        console.print("[red]Error: TELEGRAM_BOT_TOKEN not set. Use --no-bot to run without Telegram.[/red]")
        console.print("Set it in .env or export TELEGRAM_BOT_TOKEN=your_token")
        raise typer.Exit(1)

    console.print("[bold green]Starting Bug Bounty Hunter...[/bold green]")
    asyncio.run(_run_system(config, use_bot=not no_bot))


@app.command()
def scan(domain: str = typer.Argument(..., help="Domain to scan")):
    """Quick scan a single domain."""
    config = Config.from_env()
    console.print(f"[bold]Scanning {domain}...[/bold]")
    asyncio.run(_scan_domain(config, domain))


@app.command()
def platforms():
    """Fetch and display programs from all platforms."""
    config = Config.from_env()
    asyncio.run(_show_platforms(config))


@app.command()
def stats():
    """Show current stats from the database."""
    config = Config.from_env()
    asyncio.run(_show_stats(config))


@app.command()
def findings():
    """Show all findings."""
    config = Config.from_env()
    asyncio.run(_show_findings(config))


@app.command()
def report(finding_id: str = typer.Argument(..., help="Finding ID to generate report for")):
    """Generate a submission-ready report for a finding."""
    config = Config.from_env()
    asyncio.run(_generate_report(config, finding_id))


async def _run_system(config: Config, use_bot: bool = True) -> None:
    from .storage.database import Database
    from .core.orchestrator import Orchestrator
    from .bot.telegram_bot import TelegramBot

    db = Database(config.db_path)
    await db.connect()

    bot = None
    if use_bot:
        bot = TelegramBot(config.telegram_token, config.telegram_chat_id, db)

    orch = Orchestrator(config, db, bot)

    if bot:
        bot.orchestrator = orch
        await bot.start()
        await bot.send("🚀 <b>Bug Bounty Hunter started!</b>\n\nType /help for commands.")

    try:
        await orch.start()
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down...[/yellow]")
    finally:
        if bot:
            await bot.send("🔴 Bug Bounty Hunter stopping...")
            await bot.stop()
        await orch.stop()
        await db.close()


async def _scan_domain(config: Config, domain: str) -> None:
    from .storage.database import Database
    from .core.orchestrator import Orchestrator

    db = Database(config.db_path)
    await db.connect()
    orch = Orchestrator(config, db)

    await orch.scan_single(domain)

    # Show results
    targets = await db.get_targets(limit=1)
    if targets:
        t = targets[0]
        table = Table(title=f"Scan Results: {domain}")
        table.add_column("Metric", style="bold")
        table.add_column("Value")
        table.add_row("Subdomains (alive)", str(sum(1 for s in t.recon.subdomains if s.alive)))
        table.add_row("Technologies", str(len(t.recon.techs)))
        table.add_row("Endpoints", str(len(t.recon.endpoints)))
        table.add_row("Takeover Candidates", str(len(t.recon.takeover_candidates)))
        table.add_row("Secrets Found", str(len(t.recon.secrets)))
        table.add_row("Wayback URLs", str(len(t.recon.wayback_urls)))
        table.add_row("JS Files", str(len(t.recon.js_files)))
        table.add_row("Score", f"{t.score:.0f}/100")
        console.print(table)

    findings_list = await db.get_findings(limit=20)
    if findings_list:
        ft = Table(title="Findings")
        ft.add_column("Severity", style="bold")
        ft.add_column("Title")
        ft.add_column("Confidence")
        ft.add_column("Est. Bounty")
        for f in findings_list:
            color = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "blue"}.get(f.severity.value, "white")
            ft.add_row(f"[{color}]{f.severity.value.upper()}[/{color}]", f.title, f"{f.confidence:.0%}", f"${f.estimated_bounty:,.0f}")
        console.print(ft)

    await orch.stop()
    await db.close()


async def _show_platforms(config: Config) -> None:
    from .platforms import ALL_PLATFORMS
    from .analyzers.scorer import OpportunityScorer
    from .utils.http_client import HttpClient

    http = HttpClient()
    scorer = OpportunityScorer()

    for name, cls in ALL_PLATFORMS.items():
        console.print(f"\n[bold]{name.upper()}[/bold]")
        scraper = cls(http=http)
        programs = await scraper.fetch_all(max_pages=2)

        table = Table()
        table.add_column("Name", style="bold", max_width=30)
        table.add_column("Max Bounty", justify="right")
        table.add_column("Score", justify="right")
        table.add_column("Scope")
        table.add_column("Wildcards")

        for p in sorted(programs, key=lambda x: scorer.score_program(x), reverse=True)[:15]:
            table.add_row(
                p.name, f"${p.max_bounty:,.0f}", f"{p.opportunity_score:.0f}",
                str(len(p.in_scope_assets)), str(len(p.wildcard_domains)),
            )
        console.print(table)

    await http.close()


async def _show_stats(config: Config) -> None:
    from .storage.database import Database

    db = Database(config.db_path)
    await db.connect()
    stats_data = await db.get_stats()

    table = Table(title="Bug Bounty Hunter Stats")
    table.add_column("Metric", style="bold")
    table.add_column("Value")
    table.add_row("Programs", str(stats_data["programs"]))
    table.add_row("Targets", str(stats_data["targets"]))
    table.add_row("Findings", str(stats_data["findings"]))
    for sev, count in stats_data.get("by_severity", {}).items():
        table.add_row(f"  {sev}", str(count))
    table.add_row("Estimated Bounty", f"${stats_data['estimated_bounty']:,.0f}")
    table.add_row("Actual Bounty", f"${stats_data['actual_bounty']:,.0f}")
    console.print(table)
    await db.close()


async def _show_findings(config: Config) -> None:
    from .storage.database import Database

    db = Database(config.db_path)
    await db.connect()
    findings_list = await db.get_findings(limit=50)

    if not findings_list:
        console.print("[yellow]No findings yet.[/yellow]")
        await db.close()
        return

    table = Table(title="Findings")
    table.add_column("ID")
    table.add_column("Severity", style="bold")
    table.add_column("Title", max_width=40)
    table.add_column("Type")
    table.add_column("Confidence")
    table.add_column("Est. Bounty", justify="right")
    table.add_column("Status")

    for f in findings_list:
        color = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "blue"}.get(f.severity.value, "white")
        table.add_row(
            f.id, f"[{color}]{f.severity.value.upper()}[/{color}]",
            f.title, f.vuln_type.value, f"{f.confidence:.0%}",
            f"${f.estimated_bounty:,.0f}", f.status.value,
        )
    console.print(table)
    await db.close()


async def _generate_report(config: Config, finding_id: str) -> None:
    from .storage.database import Database
    from .reports.generator import ReportGenerator

    db = Database(config.db_path)
    await db.connect()
    findings_list = await db.get_findings(limit=1000)
    finding = next((f for f in findings_list if f.id == finding_id), None)

    if not finding:
        console.print(f"[red]Finding {finding_id} not found[/red]")
        await db.close()
        return

    gen = ReportGenerator()
    report_text = gen.generate(finding)
    console.print(report_text)
    await db.close()


def main():
    app()
