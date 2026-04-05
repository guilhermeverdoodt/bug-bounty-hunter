"""Simple logging setup."""
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)


def log(name: str) -> logging.Logger:
    return logging.getLogger(f"bh.{name}")
