"""Run the detectors over every unit and build the personal-data inventory."""

from __future__ import annotations

import bisect
import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, date, datetime

from . import columns
from .catalog import LINK_TYPES, mask, normalise
from .detect import detect, parse_date
from .models import Asset, Finding, Inventory, Record, Table, Unit


class Scanner:
    """Holds a random key for the length of one run. Identifiers are kept only as HMAC fingerprints under that key, so
    people can be matched across systems in memory while a saved report reveals nothing."""

    def __init__(self, today: date | None = None):
        self._key = secrets.token_bytes(32)
        self.today = today or date.today()

    def fingerprint(self, type_id: str, value: str) -> str:
        msg = f"{type_id}:{normalise(type_id, value)}".encode()
        return f"{type_id}:{hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:24]}"

    def scan(self, units: Iterable[Unit]) -> Inventory:
        t0 = time.perf_counter()
        inv = Inventory(started=datetime.now(UTC).isoformat(timespec="seconds"))
        for u in units:
            asset = Asset(u.asset_id, u.system, u.kind, 0, {k: v for k, v in u.meta.items() if k not in ("path", "error")},
                          u.meta.get("error") or u.meta.get("skipped"))
            inv.assets.append(asset)
            if u.table is not None:
                asset.rows = u.table.total_rows if u.table.total_rows is not None else u.table.rows
                self._table(u, u.table, inv)
            elif u.lines is not None:
                asset.rows = len(u.lines)
                self._text(u, u.lines, inv)
        inv.seconds = round(time.perf_counter() - t0, 2)
        return inv

    # ---- tables
    def _table(self, u: Unit, t: Table, inv: Inventory) -> None:
        found: dict[str, list[columns.ColumnResult]] = {}
        for name, values in t.columns.items():
            res = columns.classify(name, values)
            if res:
                found[name] = res
        # health, gender and the like are personal data only when the row points at a person
        person = {r.type for rs in found.values() for r in rs} - {"HEALTH", "GENDER", "SALARY", "GEO", "IP", "VEHICLE", "COMMUNITY"}
        linked = any(re.search(r"customer|user|patient|employee|member|person|emp", c) for c in [*t.columns, *(f[0] for f in t.foreign.values())])
        if not person and not linked:
            found = {c: [r for r in rs if r.type not in ("HEALTH", "GENDER", "SALARY", "COMMUNITY")] for c, rs in found.items()}
        scale = (t.total_rows or t.rows) / max(1, t.rows)
        for col, rs in found.items():
            for r in rs:
                inv.findings.append(Finding(u.asset_id, u.system, u.kind, col, r.type, round(r.count * scale), r.confidence,
                                            r.protection, r.evidence, r.sample, r.embedded, r.invalid))
        self._records(u, t, found, inv)
        self._minors(u, t, found, inv)

    def _records(self, u: Unit, t: Table, found: dict, inv: Inventory) -> None:
        whole = {c: rs[0].type for c, rs in found.items()
                 if rs and not rs[0].embedded and rs[0].protection == "plain" and rs[0].type in LINK_TYPES}
        text = [c for c, rs in found.items() if any(r.embedded and r.type in LINK_TYPES for r in rs)]
        keys = [t.key, *t.foreign] if t.key else list(t.foreign)
        if not whole and not text and not t.foreign:
            return
        for i in range(t.rows):
            prints = {self.fingerprint(ty, t.columns[c][i]) for c, ty in whole.items() if t.columns[c][i]}
            for c in text:
                if t.columns[c][i]:
                    prints |= {self.fingerprint(m.type, m.value) for m in detect(str(t.columns[c][i]), names=False)
                               if m.type in LINK_TYPES and not m.masked}
            links = {}
            for k in keys:
                v = t.columns[k][i]
                if v is not None:
                    tab, col = t.foreign.get(k, (t.name, k))
                    links[f"{u.system}.{tab}.{col}"] = str(v)
            if prints or links:
                ref = f"{t.key}={t.columns[t.key][i]}" if t.key else f"data row {i + 1}"
                inv.records.append(Record(u.asset_id, ref, frozenset(prints), links))

    def _minors(self, u: Unit, t: Table, found: dict, inv: Inventory) -> None:
        dob = next((c for c, rs in found.items() if any(r.type == "DOB" and not r.embedded and r.protection == "plain" for r in rs)), None)
        if not dob:
            return
        guard = next((c for c in t.columns if re.search(r"guardian|parent", columns.tokens(c))), None)
        flags = [c for c in t.columns if re.search(r"market|promo|track|campaign|ads?\b", columns.tokens(c))]
        n = missing = targeted = 0
        for i, v in enumerate(t.columns[dob]):
            d = parse_date(v) if v else None
            if d and age(d, self.today) < 18:
                n += 1
                missing += not guard or falsy(t.columns[guard][i])
                targeted += any(not falsy(t.columns[c][i]) for c in flags)
        if n:
            inv.facts.setdefault("minors", {})[u.asset_id] = {
                "count": n, "without_guardian_consent": missing, "marketing_on": targeted, "guardian_column": guard, "dob_column": dob}

    # ---- text
    def _text(self, u: Unit, lines: list[str], inv: Inventory) -> None:
        # join lines so labels and values on neighbouring lines stay together, then map offsets back to line numbers
        text = "\n".join(lines)
        starts, pos = [], 0
        for ln in lines:
            starts.append(pos)
            pos += len(ln) + 1
        per: dict[tuple[str, str], list] = defaultdict(list)
        by_line: dict[int, set[str]] = defaultdict(set)
        for m in detect(text):
            line = bisect.bisect_right(starts, m.start)
            per[(m.type, "masked" if m.masked else "plain")].append((line, m))
            if m.type in LINK_TYPES and not m.masked:
                by_line[line].add(self.fingerprint(m.type, m.value))
        for (ty, prot), hits in per.items():
            best = max(hits, key=lambda h: h[1].confidence)[1]
            inv.findings.append(Finding(
                u.asset_id, u.system, u.kind, "text", ty, len(hits), best.confidence, prot, best.reason,
                best.value if prot == "masked" else mask(ty, best.value), embedded=True, invalid=sum(not h[1].valid for h in hits),
                where=[f"line {n}" for n in dict.fromkeys(h[0] for h in hits)][:5]))
        # a letter or form about one person is one record; anything with several people is split by line
        all_prints = set().union(*by_line.values()) if by_line else set()
        kinds = [p.split(":")[0] for p in all_prints]
        if all_prints and len(kinds) == len(set(kinds)):
            inv.records.append(Record(u.asset_id, "whole document", frozenset(all_prints)))
        else:
            inv.records += [Record(u.asset_id, f"line {n}", frozenset(p)) for n, p in sorted(by_line.items())]


def age(born: date, today: date) -> int:
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day))


def falsy(v) -> bool:
    return v is None or str(v).strip().lower() in ("", "0", "no", "n", "false", "none", "nan", "null", "f")
