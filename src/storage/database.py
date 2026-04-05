"""SQLite async storage for all hunting data."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite

from ..models import BountyProgram, Target, Finding


class Database:
    def __init__(self, db_path: str | Path = "~/.bug-bounty-hunter/hunter.db"):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._db: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self._db = await aiosqlite.connect(str(self.db_path))
        self._db.row_factory = aiosqlite.Row
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._create_tables()

    async def close(self) -> None:
        if self._db:
            await self._db.close()

    async def _create_tables(self) -> None:
        await self._db.executescript("""
            CREATE TABLE IF NOT EXISTS programs (
                id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                name TEXT NOT NULL,
                handle TEXT NOT NULL,
                url TEXT DEFAULT '',
                data JSON NOT NULL,
                max_bounty REAL DEFAULT 0,
                opportunity_score REAL DEFAULT 0,
                discovered_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS targets (
                id TEXT PRIMARY KEY,
                program_id TEXT NOT NULL,
                platform TEXT NOT NULL,
                domain TEXT NOT NULL,
                status TEXT DEFAULT 'new',
                score REAL DEFAULT 0,
                max_bounty REAL DEFAULT 0,
                data JSON NOT NULL,
                discovered_at TEXT NOT NULL,
                last_scanned TEXT,
                scan_count INTEGER DEFAULT 0,
                FOREIGN KEY (program_id) REFERENCES programs(id)
            );

            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                target_id TEXT NOT NULL,
                program_id TEXT NOT NULL,
                platform TEXT DEFAULT '',
                title TEXT NOT NULL,
                vuln_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'found',
                confidence REAL DEFAULT 0,
                estimated_bounty REAL DEFAULT 0,
                actual_bounty REAL DEFAULT 0,
                data JSON NOT NULL,
                discovered_at TEXT NOT NULL,
                reported_at TEXT,
                FOREIGN KEY (target_id) REFERENCES targets(id)
            );

            CREATE TABLE IF NOT EXISTS scan_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                result TEXT DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_programs_platform ON programs(platform);
            CREATE INDEX IF NOT EXISTS idx_programs_score ON programs(opportunity_score DESC);
            CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(status);
            CREATE INDEX IF NOT EXISTS idx_targets_score ON targets(score DESC);
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
            CREATE INDEX IF NOT EXISTS idx_scan_log_agent ON scan_log(agent);
        """)
        await self._db.commit()

    # --- Programs ---

    async def upsert_program(self, p: BountyProgram) -> bool:
        """Insert or update. Returns True if new."""
        now = datetime.now(timezone.utc).isoformat()
        existing = await self._db.execute("SELECT id FROM programs WHERE id=? AND platform=?", (p.id, p.platform))
        is_new = await existing.fetchone() is None

        await self._db.execute("""
            INSERT INTO programs (id, platform, name, handle, url, data, max_bounty, opportunity_score, discovered_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name=excluded.name, data=excluded.data, max_bounty=excluded.max_bounty,
                opportunity_score=excluded.opportunity_score, updated_at=excluded.updated_at
        """, (p.id, p.platform, p.name, p.handle, p.url, p.model_dump_json(), p.max_bounty, p.opportunity_score, now, now))
        await self._db.commit()
        return is_new

    async def get_programs(self, platform: str | None = None, min_bounty: float = 0, limit: int = 100) -> list[BountyProgram]:
        q = "SELECT data FROM programs WHERE max_bounty >= ?"
        params: list = [min_bounty]
        if platform:
            q += " AND platform = ?"
            params.append(platform)
        q += " ORDER BY opportunity_score DESC LIMIT ?"
        params.append(limit)
        rows = await self._db.execute(q, params)
        return [BountyProgram.model_validate_json(r["data"]) async for r in rows]

    async def get_program(self, program_id: str) -> BountyProgram | None:
        row = await self._db.execute("SELECT data FROM programs WHERE id=?", (program_id,))
        r = await row.fetchone()
        return BountyProgram.model_validate_json(r["data"]) if r else None

    async def count_programs(self) -> int:
        r = await self._db.execute("SELECT COUNT(*) as c FROM programs")
        row = await r.fetchone()
        return row["c"]

    # --- Targets ---

    async def upsert_target(self, t: Target) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        existing = await self._db.execute("SELECT id FROM targets WHERE id=?", (t.id,))
        is_new = await existing.fetchone() is None

        await self._db.execute("""
            INSERT INTO targets (id, program_id, platform, domain, status, score, max_bounty, data, discovered_at, last_scanned, scan_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status=excluded.status, score=excluded.score, data=excluded.data,
                last_scanned=excluded.last_scanned, scan_count=excluded.scan_count
        """, (t.id, t.program_id, t.platform, t.domain, t.status.value, t.score, t.max_bounty, t.model_dump_json(), now, t.last_scanned.isoformat() if t.last_scanned else None, t.scan_count))
        await self._db.commit()
        return is_new

    async def get_targets(self, status: str | None = None, limit: int = 50) -> list[Target]:
        q = "SELECT data FROM targets"
        params: list = []
        if status:
            q += " WHERE status = ?"
            params.append(status)
        q += " ORDER BY score DESC LIMIT ?"
        params.append(limit)
        rows = await self._db.execute(q, params)
        return [Target.model_validate_json(r["data"]) async for r in rows]

    async def get_targets_for_recon(self, limit: int = 20) -> list[Target]:
        rows = await self._db.execute(
            "SELECT data FROM targets WHERE status IN ('new', 'recon') ORDER BY score DESC, discovered_at ASC LIMIT ?",
            (limit,)
        )
        return [Target.model_validate_json(r["data"]) async for r in rows]

    async def count_targets(self) -> int:
        r = await self._db.execute("SELECT COUNT(*) as c FROM targets")
        row = await r.fetchone()
        return row["c"]

    # --- Findings ---

    async def add_finding(self, f: Finding) -> None:
        now = datetime.now(timezone.utc).isoformat()
        await self._db.execute("""
            INSERT OR IGNORE INTO findings (id, target_id, program_id, platform, title, vuln_type, severity, status, confidence, estimated_bounty, actual_bounty, data, discovered_at, reported_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (f.id, f.target_id, f.program_id, f.platform, f.title, f.vuln_type.value, f.severity.value, f.status.value, f.confidence, f.estimated_bounty, f.actual_bounty, f.model_dump_json(), now, f.reported_at.isoformat() if f.reported_at else None))
        await self._db.commit()

    async def get_findings(self, status: str | None = None, severity: str | None = None, limit: int = 100) -> list[Finding]:
        q = "SELECT data FROM findings WHERE 1=1"
        params: list = []
        if status:
            q += " AND status = ?"
            params.append(status)
        if severity:
            q += " AND severity = ?"
            params.append(severity)
        q += " ORDER BY estimated_bounty DESC LIMIT ?"
        params.append(limit)
        rows = await self._db.execute(q, params)
        return [Finding.model_validate_json(r["data"]) async for r in rows]

    async def count_findings(self) -> int:
        r = await self._db.execute("SELECT COUNT(*) as c FROM findings")
        row = await r.fetchone()
        return row["c"]

    async def update_finding_status(self, finding_id: str, status: str) -> None:
        await self._db.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
        await self._db.commit()

    # --- Scan Log ---

    async def log_scan(self, agent: str, action: str, target: str = "", result: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        await self._db.execute(
            "INSERT INTO scan_log (agent, action, target, result, created_at) VALUES (?,?,?,?,?)",
            (agent, action, target, result, now)
        )
        await self._db.commit()

    # --- Stats ---

    async def get_stats(self) -> dict:
        programs = await self.count_programs()
        targets = await self.count_targets()
        findings = await self.count_findings()

        severity_rows = await self._db.execute(
            "SELECT severity, COUNT(*) as c FROM findings GROUP BY severity"
        )
        by_severity = {r["severity"]: r["c"] async for r in severity_rows}

        bounty_row = await self._db.execute(
            "SELECT COALESCE(SUM(estimated_bounty),0) as est, COALESCE(SUM(actual_bounty),0) as act FROM findings"
        )
        bounty = await bounty_row.fetchone()

        return {
            "programs": programs,
            "targets": targets,
            "findings": findings,
            "by_severity": by_severity,
            "estimated_bounty": bounty["est"],
            "actual_bounty": bounty["act"],
        }
