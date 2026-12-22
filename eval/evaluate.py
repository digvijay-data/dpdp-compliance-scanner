"""Measure text detection, column mapping and gap detection. Writes eval/results.json.

    python eval/evaluate.py [--fail-under-f1 0.9] [--fail-under-gaps 1.0]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from data.generate import build  # noqa: E402
from dpdpscan.detect import detect  # noqa: E402
from dpdpscan.policy import Policy  # noqa: E402
from dpdpscan.rules import GAP  # noqa: E402
from dpdpscan.runner import gather, run  # noqa: E402
from dpdpscan.scanner import Scanner  # noqa: E402
from eval.corpus import documents  # noqa: E402
from eval.heldout_schema import tables  # noqa: E402

TODAY = date(2026, 12, 22)
BASELINE = {  # what a quick regex script does: shape only, no checksum, no context
    "AADHAAR": r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b", "PAN": r"\b[A-Z]{5}\d{4}[A-Z]\b", "PHONE": r"\b(?:\+?91[ -]?)?[6-9]\d{9}\b",
    "EMAIL": r"\b[\w.+-]+@[\w.-]+\.\w{2,}\b", "CARD": r"\b(?:\d{4}[ -]?){3}\d{4}\b", "DOB": r"\b\d{1,2}/\d{1,2}/\d{4}\b"}


def prf(tp: int, fp: int, fn: int) -> dict:
    p, r = tp / (tp + fp) if tp + fp else 1.0, tp / (tp + fn) if tp + fn else 1.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0, "tp": tp, "fp": fp, "fn": fn}


def score_text(split: str, seed: int, finder, only: set[str] | None = None, show: bool = False) -> dict:
    tp, fp, fn = Counter(), Counter(), Counter()
    for text, gold in documents(split, seed):
        gold = [g for g in gold if not only or g[0] in only]
        left = list(gold)
        for t, s, e in finder(text):
            hit = next((g for g in left if g[0] == t and s < g[2] and e > g[1] and min(e, g[2]) - max(s, g[1]) >= 0.8 * (g[2] - g[1])), None)
            if hit:
                left.remove(hit)
                tp[t] += 1
            else:
                fp[t] += 1
                if show:
                    print("  FP", t, repr(text[s:e]), "in", repr(text[:90]))
        for g in left:
            fn[g[0]] += 1
            if show:
                print("  FN", g[0], repr(text[g[1]:g[2]]), "in", repr(text[:90]))
    types = sorted(set(tp) | set(fp) | set(fn))
    return {"overall": prf(sum(tp.values()), sum(fp.values()), sum(fn.values())), "by_type": {t: prf(tp[t], fp[t], fn[t]) for t in types}}


def ours(text: str):
    return [(m.type, m.start, m.end) for m in detect(text) if not m.masked]


def regex_only(text: str):
    return [(t, m.start(), m.end()) for t, p in BASELINE.items() for m in re.finditer(p, text)]


def score_company(seed: int, fixed: bool) -> dict:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "co"
        truth = build(out, seed, fixed)
        r = run(gather([f"shop=sqlite:///{out}/shop.db"], [f"files={out}/files"]), Policy.load(out / "dpdp.yaml"), TODAY)
    want = {(a, c, t) for a, cols in truth["columns"].items() for c, t in cols.items()}
    got = {(f.asset, f.field, f.type) for f in r.inventory.findings if not f.embedded}
    gaps = {x.id for x in r.results if x.status == GAP}
    return {"columns": (len(want & got), len(got - want), len(want - got)), "column_errors": sorted(map(str, want ^ got)),
            "gaps": (len(gaps & set(truth["gaps"])), len(gaps - set(truth["gaps"])), len(set(truth["gaps"]) - gaps)),
            "gap_errors": sorted(gaps ^ set(truth["gaps"])),
            "counts_ok": r.inventory.facts.get("consent", {}).get("withdrawn_but_held") == truth["withdrawn"]
            and r.inventory.facts["consent"]["no_record"] == truth["no_record"]
            and sum(m["count"] for m in r.inventory.facts.get("minors", {}).values()) == truth["minors"]}


def score_heldout_schema() -> dict:
    units, gold = tables()
    got = {(f.asset, f.field): f.type for f in Scanner(TODAY).scan(units).findings if not f.embedded}
    tp = sum(got.get(k) == t for k, t in gold.items())
    errors = {f"{a}.{c}": [gold.get((a, c)), got.get((a, c))] for a, c in gold.keys() | got.keys() if gold.get((a, c)) != got.get((a, c))}
    return prf(tp, sum(gold.get(k) != t for k, t in got.items()), len(gold) - tp) | {"columns": sum(len(u.table.columns) for u in units), "errors": errors}


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("--show", action="store_true", help="print every error")
    a.add_argument("--json", type=Path, default=ROOT / "eval" / "results.json")
    a.add_argument("--split", choices=["dev", "heldout", "fresh"], help="score one text split only and write nothing")
    a.add_argument("--fail-under-f1", type=float, default=0)
    a.add_argument("--fail-under-gaps", type=float, default=0)
    a = a.parse_args()
    if a.split:
        print(json.dumps(score_text(a.split, {"dev": 101, "heldout": 202, "fresh": 303}[a.split], ours, show=a.show), indent=1))
        return 0
    res = {"text": {"dev": score_text("dev", 101, ours, show=a.show), "heldout": score_text("heldout", 202, ours, show=a.show),
                    "fresh": score_text("fresh", 303, ours, show=a.show)}}
    only = set(BASELINE)
    res["text"]["fresh_same_types"] = {"dpdpscan": score_text("fresh", 303, lambda t: [m for m in ours(t) if m[0] in only], only)["overall"],
                                         "regex_only": score_text("fresh", 303, regex_only, only)["overall"]}
    runs = [score_company(s, fixed) for s in (11, 12, 13, 14, 15) for fixed in (False, True)]
    for k in ("columns", "gaps"):
        res[k] = prf(*[sum(r[k][i] for r in runs) for i in range(3)])
    res["columns_heldout_schema"] = score_heldout_schema()
    res["row_counts_correct"] = f"{sum(r['counts_ok'] for r in runs)}/{len(runs)}"
    res["errors"] = [e for r in runs for e in r["column_errors"] + r["gap_errors"]]
    a.json.write_text(json.dumps(res, indent=1) + "\n")
    for name, r in [("text, dev", res["text"]["dev"]["overall"]), ("text, held-out", res["text"]["heldout"]["overall"]), ("text, fresh", res["text"]["fresh"]["overall"]),
                    ("same types, ours", res["text"]["fresh_same_types"]["dpdpscan"]), ("same types, regex", res["text"]["fresh_same_types"]["regex_only"]),
                    ("columns, dev schema", res["columns"]),
                    ("columns, held-out", res["columns_heldout_schema"]), ("gaps", res["gaps"])]:
        print(f"{name:<20} P {r['precision']:.3f}  R {r['recall']:.3f}  F1 {r['f1']:.3f}  (tp {r['tp']}, fp {r['fp']}, fn {r['fn']})")
    print("row counts correct  ", res["row_counts_correct"])
    if res["errors"]:
        print("errors:", res["errors"][:20])
    bad = res["text"]["fresh"]["overall"]["f1"] < a.fail_under_f1 or min(res["gaps"]["precision"], res["gaps"]["recall"]) < a.fail_under_gaps
    return int(bad)


if __name__ == "__main__":
    raise SystemExit(main())
