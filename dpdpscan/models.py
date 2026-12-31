"""Data structures shared by the connectors, the scanner and the gap rules."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field


@dataclass
class Table:
    """Rows from a database table, spreadsheet tab, CSV or JSON file."""
    name: str
    columns: dict[str, list]
    key: str | None = None  # primary key column
    foreign: dict[str, tuple[str, str]] = field(default_factory=dict)  # column -> (table, column)
    total_rows: int | None = None

    @property
    def rows(self) -> int:
        return len(next(iter(self.columns.values()), []))


@dataclass
class Unit:
    """One thing a connector hands to the scanner: a table, or a list of text lines."""
    asset_id: str
    system: str
    kind: str  # database | spreadsheet | document | log | image | email | data file
    table: Table | None = None
    lines: list[str] | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class Finding:
    asset: str
    system: str
    kind: str
    field: str  # column name, or "text"
    type: str
    count: int
    confidence: float
    protection: str
    evidence: str
    sample: str  # masked
    embedded: bool = False
    invalid: int = 0
    where: list[str] = field(default_factory=list)  # line numbers for documents


@dataclass
class Asset:
    id: str
    system: str
    kind: str
    rows: int
    meta: dict = field(default_factory=dict)
    error: str | None = None


@dataclass
class Record:
    """Which people-identifiers occur together in one row or paragraph. Holds HMAC fingerprints only."""
    asset: str
    ref: str  # "customer_id=1042" or "line 12"
    prints: frozenset[str]
    links: dict[str, str] = field(default_factory=dict)  # "table.column" -> hashed key value


@dataclass
class Inventory:
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    records: list[Record] = field(default_factory=list, repr=False)
    facts: dict = field(default_factory=dict)  # row-level answers for the gap rules (minors, stale rows, consent)
    started: str = ""
    seconds: float = 0.0

    def partly_read(self) -> dict[str, tuple[int, int]]:
        """Tables with more rows than were read: name -> (rows read, rows in the table)."""
        return {a.id: (a.meta["rows_read"], a.rows) for a in self.assets if a.meta.get("rows_read", a.rows) < a.rows}

    def types_in(self, asset: str) -> set[str]:
        return {f.type for f in self.findings if f.asset == asset}

    def pii_assets(self) -> list[Asset]:
        ids = {f.asset for f in self.findings}
        return [a for a in self.assets if a.id in ids]

    def to_dict(self) -> dict:
        """Safe to store: masked samples, no raw values, no fingerprints."""
        return {"started": self.started, "seconds": self.seconds, "assets": [asdict(a) for a in self.assets],
                "findings": [asdict(f) for f in self.findings], "facts": self.facts}


def as_columns(rows: Iterable[dict]) -> dict[str, list]:
    rows = list(rows)
    keys = list(dict.fromkeys(k for r in rows for k in r))
    return {k: [r.get(k) for r in rows] for k in keys}
