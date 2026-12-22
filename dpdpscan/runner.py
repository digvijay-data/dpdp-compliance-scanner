"""One call that scans sources, collects row facts and evaluates the rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

from . import facts, rules
from .models import Inventory, Unit
from .policy import Policy
from .scanner import Scanner
from .sources import read_database, read_path


@dataclass
class Run:
    scanner: Scanner
    inventory: Inventory
    results: list[rules.Result]
    policy: Policy
    today: date
    dialects: dict[str, str] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in (rules.GAP, rules.UNKNOWN, rules.PASS, rules.NA)}
        for r in self.results:
            out[r.status] += 1
        return out


def gather(databases: list[str], paths: list[str], max_rows: int = 50_000) -> list[Unit]:
    """Sources are written "name=location"; without a name one is derived."""
    units: list[Unit] = []
    for i, d in enumerate(databases):
        name, loc = _split(d, f"db{i + 1}" if i else "db")
        units += read_database(loc, name, max_rows)
    for i, p in enumerate(paths):
        name, loc = _split(p, f"files{i + 1}" if i else "files")
        units += read_path(loc, name)
    return units


def _split(source: str, default: str) -> tuple[str, str]:
    name, sep, loc = source.partition("=")
    return (name, loc) if sep and name.replace("_", "").replace("-", "").isalnum() else (default, source)


def run(units: list[Unit], policy: Policy | None = None, today: date | None = None) -> Run:
    policy, today = policy or Policy(), today or date.today()
    scanner = Scanner(today)
    inv = scanner.scan(units)
    facts.collect(units, policy, inv, today)
    return Run(scanner, inv, rules.evaluate(inv, policy, today), policy, today,
               {u.asset_id: u.meta["dialect"] for u in units if "dialect" in u.meta})
