"""Suggested fixes: SQL for tables, redacted copies for files. Nothing here changes a source; the SQL is for review."""

from __future__ import annotations

import io
import re
from pathlib import Path

from .catalog import mask
from .columns import classify
from .detect import redact
from .models import Finding


def q(name: str, dialect: str = "postgresql") -> str:
    ch = "`" if dialect == "mysql" else '"'
    return ch + name.replace(ch, ch * 2) + ch


def table_name(asset: str, dialect: str) -> str:
    return ".".join(q(p, dialect) for p in asset.split(".")[1:])


def _mask_expr(type_id: str, col: str, dialect: str) -> str:
    c = q(col, dialect)
    text = f"CAST({c} AS {'CHAR' if dialect == 'mysql' else 'TEXT'})"
    last = {"AADHAAR": 4, "VID": 4, "CARD": 4, "BANK_ACCOUNT": 4, "ABHA": 4, "UAN": 4, "PAN": 2, "PASSPORT": 2, "VOTER_ID": 2,
            "DRIVING_LICENCE": 2, "GSTIN": 2, "PHONE": 3}.get(type_id)
    if last is None:
        return f"NULL AS {c}"
    tail = f"substr({text}, -{last})" if dialect == "sqlite" else f"right({text}, {last})"
    joined = f"concat('XXXX', {tail})" if dialect == "mysql" else f"'XXXX' || {tail}"
    return f"{joined} AS {c}"


def masking_view(asset: str, columns: list[str], findings: list[Finding], dialect: str) -> str:
    """A view that hides high-risk columns, for the teams that do not need the full value."""
    risky = {f.field: f.type for f in findings}
    cols = ",\n  ".join(_mask_expr(risky[c], c, dialect) if c in risky else q(c, dialect) for c in columns)
    base = asset.split(".")[-1]
    out = f"CREATE VIEW {q(base + '_masked', dialect)} AS\nSELECT\n  {cols}\nFROM {table_name(asset, dialect)};"
    if dialect == "postgresql":
        out += (f"\n\nREVOKE SELECT ON {table_name(asset, dialect)} FROM reporting_role;  -- your read-only role"
                f"\nGRANT SELECT ON {q(base + '_masked')} TO reporting_role;")
    return out


def retention_sql(asset: str, column: str, cutoff: str, dialect: str) -> str:
    t, c = table_name(asset, dialect), q(column, dialect)
    return (f"-- 1. review what would go, and drop anything a law makes you keep\nSELECT count(*) FROM {t} WHERE {c} < '{cutoff}';\n"
            f"-- 2. then erase\nDELETE FROM {t} WHERE {c} < '{cutoff}';")


def erasure_plan(by_asset: dict[str, list[tuple[str, str]]], kinds: dict[str, str], dialects: dict[str, str]) -> str:
    """SQL and manual steps for one person's erasure request, children before parents."""
    out = ["-- Review first. Keep rows that tax, medical or other law makes you retain (s.8(7), s.12(3)).", "BEGIN;"]
    manual = []
    parents = {a: {how.removeprefix("foreign key to ") for _, how in refs if how.startswith("foreign key")} for a, refs in by_asset.items()}

    def depth(asset: str, seen: tuple[str, ...] = ()) -> int:
        return 1 + max((depth(p, (*seen, asset)) for p in parents.get(asset, ()) if p not in seen and p != asset), default=0)

    for asset, refs in sorted(by_asset.items(), key=lambda kv: -depth(kv[0])):
        if kinds.get(asset) == "database":
            d = dialects.get(asset, "postgresql")
            pairs = [r.split("=", 1) for r, _ in refs if "=" in r]
            if pairs:
                # always quoted: databases convert '42' for a number column, but a bare 0042 would match another person's '42'
                vals = ", ".join("'" + v.replace("'", "''") + "'" for _, v in pairs)
                out.append(f"DELETE FROM {table_name(asset, d)} WHERE {q(pairs[0][0], d)} IN ({vals});")
            else:
                manual.append(f"-- {asset}: no primary key, delete {len(refs)} matching row(s) by hand")
        else:
            manual.append(f"-- {asset}: {', '.join(r for r, _ in refs[:5])}")
    out.append("COMMIT;")
    if manual:
        out += ["", "-- Files and exports to edit or delete:", *manual]
    return "\n".join(out)


REDACTABLE = {".txt", ".log", ".md", ".sql", ".csv", ".tsv", ".json", ".jsonl", ".xlsx", ".docx", ".html", ".xml"}


def redact_file(name: str, data: bytes, style: str = "mask") -> bytes:
    """A masked copy in the same format. Whole columns are masked by type; free text is masked by match."""
    ext = Path(name).suffix.lower()
    if ext not in REDACTABLE:
        raise ValueError(f"cannot redact {ext or 'this file type'}; supported: {', '.join(sorted(REDACTABLE))}")
    if ext == ".xlsx":
        return _redact_xlsx(data, style)
    if ext == ".docx":
        return _redact_docx(data, style)
    from .sources.files import _csv, _decode

    text = _decode(data)
    if ext in (".csv", ".tsv"):
        import csv

        t = _csv(name, data, "\t" if ext == ".tsv" else None)
        cols = {c: redact_column(c, v, style) for c, v in t.columns.items()}
        buf = io.StringIO()
        w = csv.writer(buf, delimiter="\t" if ext == ".tsv" else ",", lineterminator="\n")
        if not all(re.fullmatch(r"column_\d+", c) for c in cols):
            w.writerow(cols)
        w.writerows(zip(*cols.values()))
        return buf.getvalue().encode()
    if ext in (".json", ".jsonl"):
        import json

        try:
            docs, one = [json.loads(text)], True
        except json.JSONDecodeError:
            docs, one = [json.loads(ln) for ln in text.splitlines() if ln.strip()], False
        docs = [_redact_json(d, "", style) for d in docs]
        return (json.dumps(docs[0], ensure_ascii=False, indent=2) if one else
                "\n".join(json.dumps(d, ensure_ascii=False) for d in docs) + "\n").encode()
    return redact(text, style=style).encode()


def redact_column(name: str, values: list, style: str = "mask") -> list:
    from .catalog import label

    whole = next((r for r in classify(name, values) if not r.embedded and r.protection == "plain"), None)
    if whole:
        return [v if v in (None, "") else f"[{label(whole.type).upper()}]" if style == "tag" else mask(whole.type, str(v)) for v in values]
    return [_redact_value(v, style) for v in values]


def _redact_value(v, style: str):
    if isinstance(v, int) and not isinstance(v, bool):  # a phone number stored as a number
        new = redact(str(v), style=style)
        return v if new == str(v) else new
    return redact(v, style=style) if isinstance(v, str) else v


def _redact_json(obj, key: str, style: str):
    if isinstance(obj, dict):
        return {k: _redact_json(v, k, style) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_json(v, key, style) for v in obj]
    if obj is None or isinstance(obj, bool):
        return obj
    return redact_column(key, [obj], style)[0]


def _redact_xlsx(data: bytes, style: str) -> bytes:
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(data))
    for ws in wb.worksheets:
        width = max((sum(c.value is not None for c in r) for r in ws.iter_rows(max_row=15)), default=0)
        head = next((r[0].row for r in ws.iter_rows(max_row=15) if sum(c.value is not None for c in r) >= width * 0.6), 1)
        for col in ws.iter_cols(min_row=head):
            for cell, new in zip(col[1:], redact_column(str(col[0].value or ""), [c.value for c in col[1:]], style)):
                if new != cell.value:
                    cell.value = new
        for row in ws.iter_rows(max_row=head - 1) if head > 1 else []:
            for cell in row:
                if isinstance(cell.value, str):
                    cell.value = redact(cell.value, style=style)
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _redact_docx(data: bytes, style: str) -> bytes:
    from docx import Document

    d = Document(io.BytesIO(data))
    paras = list(d.paragraphs) + [p for s in d.sections for p in (*s.header.paragraphs, *s.footer.paragraphs)]
    for p in paras:
        _set_text(p, redact(p.text, style=style))
    for t in d.tables:
        for row in t.rows:
            cells = [c.text for c in row.cells]
            for i, c in enumerate(row.cells):
                # a label cell gives the value cell its context
                new = redact_column(cells[i - 1], [cells[i]], style)[0] if i and len(cells) == 2 else redact(cells[i], style=style)
                if new != cells[i]:
                    _set_text(c.paragraphs[0], new)
                    for extra in c.paragraphs[1:]:
                        _set_text(extra, "")
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _set_text(p, new: str) -> None:
    if p.text != new:
        for r in p.runs[1:]:
            r.text = ""
        if p.runs:
            p.runs[0].text = new
        else:
            p.add_run(new)
