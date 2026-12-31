"""Command line: scan, person, redact, notice."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from sqlalchemy.exc import SQLAlchemyError

from . import __version__, report
from .diff import changes, changes_text
from .fixes import REDACTABLE, erasure_plan, redact_file
from .people import find_person
from .policy import Policy
from .rules import GAP, SEVERITY
from .runner import Run, gather, run


def _sources(p: argparse.ArgumentParser, max_rows: int = 50_000) -> None:
    p.add_argument("--db", action="append", default=[], metavar="NAME=URL", help="SQLAlchemy URL, e.g. shop=postgresql+psycopg://...")
    p.add_argument("--path", action="append", default=[], metavar="NAME=PATH", help="file or folder")
    p.add_argument("--policy", help="dpdp.yaml manifest")
    p.add_argument("--today", type=date.fromisoformat, help="evaluate as of this date (YYYY-MM-DD)")
    p.add_argument("--max-rows", type=int, default=max_rows, help=f"rows read per table (default {max_rows:,})")


def _run(a) -> Run:
    if not a.db and not a.path:
        sys.exit("error: give at least one --db or --path")
    try:
        units = gather(a.db, a.path, a.max_rows)
    except (SQLAlchemyError, FileNotFoundError) as exc:
        sys.exit(f"error: cannot open a source: {str(getattr(exc, 'orig', None) or exc).splitlines()[0]}")
    return run(units, Policy.load(a.policy) if a.policy else None, a.today)


def cmd_scan(a) -> int:
    r = _run(a)
    inv, c = r.inventory, r.counts()
    print(f"{r.policy.organisation.name}: {len(inv.assets)} stores scanned in {inv.seconds}s, {len(inv.pii_assets())} hold personal data")
    print(report.days_text(r))
    print("  ".join(f"{k}: {v}" for k, v in c.items()), "\n")
    for x in r.results:
        if x.status == GAP:
            print(f"  [{x.severity:<8}] {x.id:<6} {x.summary}  ({', '.join(x.refs)})")
    _not_read(r)
    diff = None
    if a.since:
        diff = changes(json.loads(Path(a.since).read_text(encoding="utf-8")), json.loads(report.to_json(r)))
        print("\n" + changes_text(diff))
    if a.out:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.html").write_text(report.to_html(r, diff), encoding="utf-8")
        (out / "report.json").write_text(report.to_json(r), encoding="utf-8")
        (out / "data_map.xlsx").write_bytes(report.to_excel(r))
        (out / "draft_notice.md").write_text(report.draft_notice(r), encoding="utf-8")
        print(f"\nwrote report.html, report.json, data_map.xlsx, draft_notice.md to {out}")
    if a.fail_on_new and (diff["new_gaps"] or diff["new_data"]):
        return 1
    if a.fail_on:
        return int(any(x.status == GAP and SEVERITY[x.severity] <= SEVERITY[a.fail_on] for x in r.results))
    return 0


def _not_read(r: Run) -> bool:
    """Say what the answer does not cover. True when something is missing."""
    errors = [(x.id, x.error) for x in r.inventory.assets if x.error]
    partial = [(k, f"{read:,} of {total:,} rows read, raise --max-rows for all") for k, (read, total) in r.inventory.partly_read().items()]
    for name, why in errors + partial:
        print(f"  [{'partly read' if (name, why) in partial else 'not read'}] {name}: {why}")
    return bool(errors or partial)


def cmd_person(a) -> int:
    r = _run(a)
    try:
        fp = find_person(r.scanner, r.inventory, a.id)
    except ValueError as exc:
        sys.exit(f"error: {exc}")
    print(f"{len(fp.records)} records in {len(fp.by_asset)} stores")
    for asset, refs in fp.by_asset.items():
        print(f"  {asset}: {', '.join(ref for ref, _ in refs[:6])}{' ...' if len(refs) > 6 else ''}  [{refs[0][1]}]")
    if a.sql:
        kinds = {x.id: x.kind for x in r.inventory.assets}
        print("\n" + erasure_plan(fp.by_asset, kinds, r.dialects))
    if _not_read(r):
        print("This answer is INCOMPLETE: the stores above may hold more about this person.", file=sys.stderr)
        return 2
    return 0


def cmd_redact(a) -> int:
    src, out = Path(a.source), Path(a.out)
    if out.resolve() == src.resolve() or src.resolve() in out.resolve().parents:
        sys.exit("error: write the copies outside the source folder")
    files = [src] if src.is_file() else [p for p in sorted(src.rglob("*")) if p.is_file()]
    skipped = []
    for f in files:
        rel = Path(f.name) if src.is_file() else f.relative_to(src)
        if f.suffix.lower() not in REDACTABLE:
            skipped.append(str(rel))
            continue
        target = out / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(redact_file(f.name, f.read_bytes(), a.style))
        print(f"redacted {rel}")
    if skipped:
        print(f"NOT redacted (unsupported type): {', '.join(skipped)}", file=sys.stderr)
    return 0


def cmd_notice(a) -> int:
    print(report.draft_notice(_run(a)))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="dpdpscan", description="Find Indian personal data and check it against the DPDP Act and Rules.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(required=True)
    s = sub.add_parser("scan", help="scan sources and report gaps")
    _sources(s)
    s.add_argument("--out", help="folder for the HTML, JSON, Excel and notice files")
    s.add_argument("--fail-on", choices=list(SEVERITY), help="exit 1 if there is a gap of this severity or worse (for CI)")
    s.add_argument("--since", metavar="REPORT.JSON", help="report.json of an earlier scan: list what is new, gone and fixed")
    s.add_argument("--fail-on-new", action="store_true", help="with --since, exit 1 if there is a new gap or a new kind of personal data")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("person", help="find everything held about one person (exits with 2 if something could not be read)")
    _sources(s, 1_000_000)  # an access request needs every row, not a sample
    s.add_argument("--id", action="append", required=True, help="phone, email, PAN, Aadhaar... repeat for several")
    s.add_argument("--sql", action="store_true", help="also draft the erasure SQL")
    s.set_defaults(fn=cmd_person)
    s = sub.add_parser("redact", help="write masked copies of files")
    s.add_argument("source")
    s.add_argument("--out", required=True)
    s.add_argument("--style", choices=["mask", "tag"], default="mask")
    s.set_defaults(fn=cmd_redact)
    s = sub.add_parser("notice", help="draft an itemised privacy notice")
    _sources(s)
    s.set_defaults(fn=cmd_notice)
    a = p.parse_args(argv)
    if getattr(a, "fail_on_new", False) and not a.since:
        p.error("--fail-on-new needs --since")
    return a.fn(a)
