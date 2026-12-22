"""Statute and rule references, commencement dates and penalty ceilings, loaded from law.yaml."""

from __future__ import annotations

from datetime import date
from functools import lru_cache
from pathlib import Path

import yaml


@lru_cache(maxsize=1)
def law() -> dict:
    return yaml.safe_load((Path(__file__).parent / "law.yaml").read_text())


def main_date() -> date:
    return next(c["date"] for c in law()["commencement"] if c.get("main"))


def days_left(today: date) -> int:
    return (main_date() - today).days


def cite(ref: str) -> str:
    return law()["provisions"][ref]


def ceiling(kind: str) -> int:
    return law()["penalties"][kind]["crore"]
