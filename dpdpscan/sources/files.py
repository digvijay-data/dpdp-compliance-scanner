"""Read files: CSV, Excel, JSON, SQL dumps, logs, text, Word, PDF, scans, email and zip archives."""

from __future__ import annotations

import csv
import email
import email.policy
import io
import json
import os
import re
import shutil
import stat
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from ..models import Table, Unit, as_columns

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build"}
TEXT = {".txt", ".md", ".log", ".sql", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env", ".py", ".js", ".ts", ".java", ".html",
        ".htm", ".xml", ".rst", ".out"}
IMAGES = {".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".webp"}
MAX_BYTES = 60 * 1024 * 1024
MAX_ZIP_BYTES = 200 * 1024 * 1024


class Unreadable(Exception):
    """The file could not be scanned. The scanner reports it instead of hiding it."""


def read_path(root: str | Path, system: str) -> Iterator[Unit]:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(root)
    paths = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and not p.is_symlink() and not SKIP_DIRS & set(p.relative_to(root).parts))
    for p in paths:
        rel = p.name if root.is_file() else p.relative_to(root).as_posix()
        st = p.stat()
        meta = {"path": str(p), "bytes": st.st_size, "modified": datetime.fromtimestamp(st.st_mtime, UTC).date().isoformat(),
                "world_readable": bool(st.st_mode & stat.S_IROTH) if os.name == "posix" else None}
        if st.st_size > MAX_BYTES:
            yield Unit(f"{system}/{rel}", system, "data file", meta=meta | {"error": f"larger than {MAX_BYTES >> 20} MB, not scanned"})
            continue
        try:
            units = list(read_bytes(rel, p.read_bytes(), system))
        except Exception as exc:  # one bad file must not stop the scan
            yield Unit(f"{system}/{rel}", system, "data file", meta=meta | {"error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        for u in units:
            u.meta = meta | u.meta
            yield u


def read_bytes(name: str, data: bytes, system: str, depth: int = 0) -> Iterator[Unit]:
    ext = Path(name).suffix.lower()
    aid = f"{system}/{name}"
    if ext in (".csv", ".tsv"):
        yield Unit(aid, system, "data file", _csv(name, data, "\t" if ext == ".tsv" else None))
    elif ext in (".xlsx", ".xlsm"):
        yield from _excel(name, aid, data, system)
    elif ext in (".json", ".jsonl", ".ndjson"):
        yield from _json(name, aid, data, system)
    elif ext == ".parquet":
        import pyarrow.parquet as pq

        yield Unit(aid, system, "data file", Table(name, pq.read_table(io.BytesIO(data)).to_pydict()))
    elif ext == ".pdf":
        lines, how = _pdf(data)
        yield Unit(aid, system, "document", lines=lines, meta={"read_by": how})
    elif ext == ".docx":
        yield Unit(aid, system, "document", lines=_docx(data))
    elif ext in IMAGES:
        from PIL import Image

        yield Unit(aid, system, "image", lines=_ocr(Image.open(io.BytesIO(data))), meta={"read_by": "OCR"})
    elif ext == ".eml":
        yield from _email(name, data, system, depth)
    elif ext == ".zip" and depth < 2:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if sum(i.file_size for i in z.infolist()) > MAX_ZIP_BYTES:
                raise Unreadable("archive expands to more than 200 MB")
            for i in z.infolist():
                if not i.is_dir():
                    if i.flag_bits & 1:
                        raise Unreadable("archive is password protected")
                    yield from read_bytes(f"{name}!{i.filename}", z.read(i), system, depth + 1)
    elif ext in TEXT or _looks_text(data):
        yield Unit(aid, system, "log" if ext in (".log", ".out") or "log" in Path(name).parts[:-1] else "document",
                   lines=_decode(data).splitlines())
    else:
        yield Unit(aid, system, "data file", meta={"skipped": f"unsupported type {ext or '(none)'}"})


def _looks_text(data: bytes) -> bool:
    head = data[:4096]
    return bool(head) and b"\0" not in head and sum(b > 126 or b < 9 for b in head) < 0.3 * len(head)


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "cp1252"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def _csv(name: str, data: bytes, sep: str | None) -> Table:
    text = _decode(data)
    if sep is None:
        first = text.split("\n", 1)[0]
        sep = max(",;|\t", key=first.count)
    rows = [r for r in csv.reader(io.StringIO(text), delimiter=sep) if any(c.strip() for c in r)]
    return _with_header(name, rows)


def _with_header(name: str, rows: list[list]) -> Table:
    if not rows:
        return Table(name, {})
    head = [str(c or "").strip() for c in rows[0]]
    # an export without a header row: the first row already holds data
    if any(re.search(r"@|\d{6,}", c) for c in head):
        head, body = [f"column_{i + 1}" for i in range(len(head))], rows
    else:
        body = rows[1:]
    names: list[str] = []
    for i, h in enumerate(head):
        h = h or f"column_{i + 1}"
        names.append(h if h not in names else f"{h}_{i + 1}")
    return Table(name, {h: [r[i] if i < len(r) else None for r in body] for i, h in enumerate(names)})


def _excel(name: str, aid: str, data: bytes, system: str) -> Iterator[Unit]:
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    for ws in wb.worksheets:
        rows = [list(r) for r in ws.iter_rows(values_only=True) if any(c is not None for c in r)]
        # skip title rows above the real header
        width = max((sum(c is not None for c in r) for r in rows[:15]), default=0)
        while len(rows) > 1 and sum(c is not None for c in rows[0]) < width * 0.6:
            rows.pop(0)
        if rows:
            yield Unit(f"{aid}#{ws.title}", system, "spreadsheet", _with_header(f"{name}#{ws.title}", rows),
                       meta={"hidden_sheet": ws.sheet_state != "visible"})


def _flatten(obj, prefix: str = "") -> dict:
    if isinstance(obj, dict):
        out: dict = {}
        for k, v in obj.items():
            out |= _flatten(v, f"{prefix}{k}.")
        return out
    if isinstance(obj, list):
        if all(not isinstance(v, (dict, list)) for v in obj):
            return {prefix[:-1]: ", ".join(map(str, obj))} if obj else {}
        out = {}
        for i, v in enumerate(obj):
            out |= _flatten(v, f"{prefix}{i}.")
        return out
    return {prefix[:-1] or "value": obj}


def _json(name: str, aid: str, data: bytes, system: str) -> Iterator[Unit]:
    text = _decode(data)
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        obj = [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    if isinstance(obj, dict):
        lists = {k: v for k, v in obj.items() if isinstance(v, list) and v and isinstance(v[0], dict)}
        if lists:
            for k, v in lists.items():
                yield Unit(f"{aid}#{k}", system, "data file", Table(k, as_columns(_flatten(r) for r in v)))
            rest = _flatten({k: v for k, v in obj.items() if k not in lists})
            if rest:
                yield Unit(aid, system, "data file", Table(name, as_columns([rest])))
            return
        obj = [obj]
    yield Unit(aid, system, "data file", Table(name, as_columns(_flatten(r) if isinstance(r, dict) else {"value": r} for r in obj)))


def _docx(data: bytes) -> list[str]:
    from docx import Document

    d = Document(io.BytesIO(data))
    lines = [p.text for p in d.paragraphs]
    for t in d.tables:
        lines += [": ".join(dict.fromkeys(c.text.strip() for c in r.cells)) for r in t.rows]
    for sec in d.sections:
        lines += [p.text for p in (*sec.header.paragraphs, *sec.footer.paragraphs)]
    return [ln for ln in lines if ln.strip()]


def _pdf(data: bytes) -> tuple[list[str], str]:
    import pdfplumber

    lines: list[str] = []
    ocr = False
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page in pdf.pages:
            text = page.extract_text() or ""
            if len(text.strip()) < 20 and page.images:
                ocr = True
                lines += _ocr(page.to_image(resolution=250).original)
            else:
                lines += text.splitlines()
    return lines, "OCR" if ocr else "text layer"


def _ocr(image) -> list[str]:
    if not shutil.which("tesseract"):
        raise Unreadable("needs OCR: install tesseract-ocr")
    os.environ.setdefault("OMP_THREAD_LIMIT", "1")
    import pytesseract
    from PIL import ImageOps

    im = ImageOps.autocontrast(ImageOps.exif_transpose(image).convert("L"))
    if im.width < 1400:
        im = im.resize((1400, int(im.height * 1400 / im.width)))
    return [repair_ocr(ln) for ln in pytesseract.image_to_string(im, config="--psm 6").splitlines() if ln.strip()]


_TO_DIGIT = str.maketrans("OQDISBZG", "00015826")


def repair_ocr(line: str) -> str:
    """Undo O/0, I/1, S/5 mix-ups, only where a label says a PAN or Aadhaar follows."""
    line = re.sub(r"(\bPAN\b[^A-Z0-9]*[A-Z]{5})([0-9OQDISBZG]{4})([A-Z])\b", lambda m: m[1] + m[2].translate(_TO_DIGIT) + m[3], line)
    return re.sub(r"((?:aadhaar|uid)[^\d]{0,20}?)((?:[0-9OQDISBZG]{4} ?){3})\b", lambda m: m[1] + m[2].translate(_TO_DIGIT), line, flags=re.I)


def _email(name: str, data: bytes, system: str, depth: int) -> Iterator[Unit]:
    msg = email.message_from_bytes(data, policy=email.policy.default)
    lines = [f"{h}: {msg[h]}" for h in ("From", "To", "Cc", "Subject") if msg[h]]
    body = msg.get_body(preferencelist=("plain", "html"))
    if body:
        lines += re.sub(r"<[^>]+>", " ", body.get_content()).splitlines()
    yield Unit(f"{system}/{name}", system, "email", lines=lines)
    if depth < 2:
        for att in msg.iter_attachments():
            payload = att.get_payload(decode=True)
            if payload:
                yield from read_bytes(f"{name}!{att.get_filename() or 'attachment'}", payload, system, depth + 1)
