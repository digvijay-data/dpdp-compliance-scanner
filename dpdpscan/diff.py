"""What changed since an earlier scan. Works on two saved reports, which hold no raw values."""

from __future__ import annotations

from .catalog import label
from .rules import GAP


def _data(rep: dict) -> dict[tuple[str, str, str], dict]:
    return {(f["asset"], f["field"], f["type"]): f for f in rep["inventory"]["findings"] if f["protection"] in ("plain", "weakly hashed")}


def changes(old: dict, new: dict) -> dict:
    """A store that could not be read this time is not counted as cleaned up."""
    before, after = _data(old), _data(new)
    readable = {a["id"] for a in new["inventory"]["assets"] if not a["error"]}
    unread = {a["id"] for a in new["inventory"]["assets"] if a["error"]}
    status = {r["id"]: r["status"] for r in old["results"]}
    gaps = {r["id"]: r for r in new["results"] if r["status"] == GAP}
    line = lambda k: {"store": k[0], "field": k[1], "data": label(k[2])}  # noqa: E731
    return {
        "since": old["as_of"],
        "new_stores": sorted(readable - {a["id"] for a in old["inventory"]["assets"]}),
        "new_data": [line(k) for k in sorted(after.keys() - before.keys())],
        "gone_data": [line(k) for k in sorted(before.keys() - after.keys()) if k[0] not in unread],
        "new_gaps": [{"id": i, "summary": r["summary"]} for i, r in gaps.items() if status.get(i) != GAP],
        "fixed_gaps": [{"id": r["id"], "summary": r["summary"]} for r in new["results"] if status.get(r["id"]) == GAP and r["status"] == "pass"],
    }


def changes_text(d: dict) -> str:
    if not any(v for k, v in d.items() if k != "since"):
        return f"Nothing changed since {d['since']}"
    out = [f"Since {d['since']}:"]
    out += [f"  new gap      {g['id']:<6} {g['summary']}" for g in d["new_gaps"]]
    out += [f"  fixed        {g['id']:<6} {g['summary']}" for g in d["fixed_gaps"]]
    out += [f"  new store    {s}" for s in d["new_stores"]]
    out += [f"  new data     {x['store']} / {x['field']}: {x['data']}, unprotected" for x in d["new_data"]]
    out += [f"  gone         {x['store']} / {x['field']}: {x['data']}" for x in d["gone_data"]]
    return "\n".join(out)
