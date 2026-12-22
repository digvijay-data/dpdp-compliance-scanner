"""REST API. Uploaded content is scanned in memory and never stored; responses carry masked samples only.

    uvicorn api.main:app --port 8000
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import date
from typing import Literal

import yaml
from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field, ValidationError

from dpdpscan import __version__, law
from dpdpscan.catalog import TYPES, mask
from dpdpscan.detect import detect, redact
from dpdpscan.fixes import redact_file
from dpdpscan.policy import Policy
from dpdpscan.runner import run
from dpdpscan.sources.files import MAX_BYTES, read_bytes

app = FastAPI(title="dpdpscan", version=__version__, description="Find Indian personal data and check it against the DPDP Act and Rules")


class TextIn(BaseModel):
    text: str = Field(max_length=200_000)
    style: Literal["mask", "tag"] = "mask"


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "law_verified_on": law.law()["verified_on"], "days_to_main_obligations": law.days_left(date.today())}


@app.post("/detect")
def detect_text(body: TextIn) -> dict:
    hits = detect(body.text)
    return {"findings": [{"type": m.type, "label": TYPES[m.type].label, "risk": TYPES[m.type].risk, "start": m.start, "end": m.end, "confidence": m.confidence,
                          "valid": m.valid, "already_masked": m.masked, "sample": m.value if m.masked else mask(m.type, m.value), "why": m.reason} for m in hits],
            "redacted": redact(body.text, hits, body.style)}


async def _read(f: UploadFile) -> bytes:
    data = await f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise HTTPException(413, f"{f.filename} is larger than {MAX_BYTES >> 20} MB")
    return data


@app.post("/scan")
async def scan(files: list[UploadFile] = File(...), policy: str = Form("")) -> dict:
    """Scan files. `policy` is the text of a dpdp.yaml manifest; without it, declared checks return "needs evidence"."""
    try:
        manifest = Policy.model_validate(yaml.safe_load(policy) or {})
    except (yaml.YAMLError, ValidationError) as exc:
        raise HTTPException(422, f"policy manifest: {exc}") from None
    units = []
    for f in files:
        data = await _read(f)
        try:
            units += read_bytes(f.filename or "upload", data, "upload")
        except Exception as exc:
            raise HTTPException(422, f"could not read {f.filename}: {type(exc).__name__}") from None
    r = run(units, manifest)
    return {"counts": r.counts(), "inventory": [asdict(f) for f in r.inventory.findings], "results": [x.to_dict() for x in r.results]}


@app.post("/redact")
async def redact_upload(file: UploadFile = File(...), style: Literal["mask", "tag"] = Form("mask")) -> Response:
    try:
        out = redact_file(file.filename or "upload.txt", await _read(file), style)
    except ValueError as exc:
        raise HTTPException(415, str(exc)) from None
    return Response(out, media_type="application/octet-stream", headers={"Content-Disposition": 'attachment; filename="redacted"'})
