from .base import PlatformScraper
from .hackerone import HackerOneScraper
from .bugcrowd import BugcrowdScraper
from .intigriti import IntigritiScraper

ALL_PLATFORMS: dict[str, type[PlatformScraper]] = {
    "hackerone": HackerOneScraper,
    "bugcrowd": BugcrowdScraper,
    "intigriti": IntigritiScraper,
}

__all__ = ["PlatformScraper", "HackerOneScraper", "BugcrowdScraper", "IntigritiScraper", "ALL_PLATFORMS"]
