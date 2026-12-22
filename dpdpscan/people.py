"""Answer an access or erasure request: where does one person's data live?

Starts from the identifiers the person gives, then follows identifiers that share a row with them (their email leads to
their phone, the phone to a CSV export) and foreign keys (their customer_id leads to their orders).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .catalog import LINK_TYPES
from .detect import detect
from .models import Inventory, Record
from .scanner import Scanner


@dataclass
class Footprint:
    given: list[str]  # types recognised in the request
    records: list[Record] = field(default_factory=list)
    via: dict[int, str] = field(default_factory=dict)  # index in records -> how it was reached
    linked_types: set[str] = field(default_factory=set)
    by_asset: dict[str, list[tuple[str, str]]] = field(default_factory=dict)

    @property
    def assets(self) -> list[str]:
        return list(self.by_asset)


def recognise(identifiers: list[str]) -> list[tuple[str, str]]:
    out = []
    for raw in identifiers:
        hits = [m for m in detect(raw, names=False, threshold=0.25) if m.type in LINK_TYPES and not m.masked]
        if hits:
            best = max(hits, key=lambda m: m.confidence)
            out.append((best.type, best.value))
    return out


def find_person(scanner: Scanner, inv: Inventory, identifiers: list[str], max_hops: int = 4) -> Footprint:
    given = recognise(identifiers)
    if not given:
        raise ValueError("no phone number, email, PAN, Aadhaar, ABHA, passport or UPI ID recognised in the request")
    by_print, by_link = defaultdict(set), defaultdict(set)
    for i, r in enumerate(inv.records):
        for p in r.prints:
            by_print[p].add(i)
        for k, v in r.links.items():
            by_link[(k, v)].add(i)
    # an identifier seen next to several different people (a family phone, a shop's number) must not chain them together
    peers = defaultdict(lambda: defaultdict(set))
    for r in inv.records:
        for p in r.prints:
            for q in r.prints:
                if p != q:
                    peers[p][q.split(":")[0]].add(q)
    shared = {p for p, kinds in peers.items() if any(len(v) > 1 for k, v in kinds.items() if k in ("AADHAAR", "PAN", "PASSPORT", "ABHA"))
              or sum(len(v) > 2 for v in kinds.values()) > 0}

    start = {scanner.fingerprint(t, v) for t, v in given}
    seen_prints, frontier = set(start), set(start)
    reached: dict[int, str] = {}
    for hop in range(max_hops):
        hits = {i for p in frontier for i in by_print[p]} - reached.keys()
        if not hits:
            break
        for i in hits:
            reached[i] = "given identifier" if hop == 0 else "linked identifier"
        frontier = {p for i in hits for p in inv.records[i].prints if p not in shared} - seen_prints
        seen_prints |= frontier
    # rows that point at a matched row through a foreign key
    queue = list(reached)
    while queue:
        r = inv.records[queue.pop()]
        own = next(((k, v) for k, v in r.links.items() if r.ref == f"{k.rsplit('.', 1)[1]}={v}" and r.asset == k.rsplit(".", 1)[0]), None)
        if own:
            for i in by_link[own] - reached.keys():
                if inv.records[i].asset != r.asset:
                    reached[i] = f"foreign key to {r.asset}"
                    queue.append(i)
    fp = Footprint([t for t, _ in given])
    for i in sorted(reached):
        r = inv.records[i]
        fp.records.append(r)
        fp.via[len(fp.records) - 1] = reached[i]
        fp.by_asset.setdefault(r.asset, []).append((r.ref, reached[i]))
        fp.linked_types |= {p.split(":")[0] for p in r.prints if p in seen_prints}
    return fp
