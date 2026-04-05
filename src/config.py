"""Central configuration loaded from env vars."""
from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel, Field


class Config(BaseModel):
    # Telegram
    telegram_token: str = ""
    telegram_chat_id: str = ""

    # Platform keys
    hackerone_api_key: str = ""
    hackerone_username: str = ""
    bugcrowd_api_key: str = ""
    intigriti_api_key: str = ""

    # Discord
    discord_webhook: str = ""

    # Scanning
    rate_limit: float = 5.0
    max_concurrent: int = 20
    request_timeout: int = 15

    # Scoring
    min_bounty: float = 100.0
    prefer_new_programs: bool = True
    new_program_days: int = 30

    # Scheduling (minutes)
    platform_interval: int = 30
    recon_interval: int = 60
    analysis_interval: int = 120

    # Storage
    data_dir: Path = Field(default_factory=lambda: Path.home() / ".bug-bounty-hunter")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "hunter.db"

    @classmethod
    def from_env(cls) -> Config:
        return cls(
            telegram_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
            hackerone_api_key=os.getenv("HACKERONE_API_KEY", ""),
            hackerone_username=os.getenv("HACKERONE_USERNAME", ""),
            bugcrowd_api_key=os.getenv("BUGCROWD_API_KEY", ""),
            intigriti_api_key=os.getenv("INTIGRITI_API_KEY", ""),
            discord_webhook=os.getenv("DISCORD_WEBHOOK_URL", ""),
            data_dir=Path(os.getenv("BH_DATA_DIR", str(Path.home() / ".bug-bounty-hunter"))),
        )
