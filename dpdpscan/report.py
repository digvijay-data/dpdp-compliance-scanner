"""Outputs: HTML report, Excel data map, JSON, and a draft itemised notice. All samples are masked."""

from __future__ import annotations

import io
import json
from collections import defaultdict

from jinja2 import Environment

from . import law
from .catalog import RISK_ORDER, TYPES, label
from .diff import changes_text
from .rules import GAP, NA, PASS, UNKNOWN
from .runner import Run

BASIS = {"consent": "your consent", "voluntary": "you gave it to us for this purpose (s.7(a))", "legal": "a legal obligation",
         "employment": "employment purposes", "medical": "a medical emergency", "state": "a State function"}


def data_map(run: Run) -> list[dict]:
    """One row per store and data type: the core of a record of processing."""
    rows = []
    errors = {a.id: a for a in run.inventory.assets}
    for f in run.inventory.findings:
        p = run.policy.purpose_for(f.asset)
        rows.append({"System": f.system, "Store": f.asset, "Kind": errors[f.asset].kind, "Field": f.field, "Data": label(f.type),
                     "Group": TYPES[f.type].group, "Risk": TYPES[f.type].risk, "Values": f.count, "Protection": f.protection,
                     "In free text": "yes" if f.embedded else "no", "Confidence": f.confidence, "Masked sample": f.sample,
                     "Why": f.evidence, "Purpose": p.purpose if p else "", "Basis": p.basis if p else "",
                     "Retention (days)": p.retention_days if p else None, "Region": p.region if p else "", "Owner": p.owner if p else ""})
    return sorted(rows, key=lambda r: (r["Store"], RISK_ORDER[r["Risk"]], r["Data"]))


def to_json(run: Run) -> str:
    return json.dumps({"tool": "dpdpscan", "as_of": run.today.isoformat(), "organisation": run.policy.organisation.name,
                       "days_to_main_obligations": law.days_left(run.today), "counts": run.counts(),
                       "results": [r.to_dict() for r in run.results], "inventory": run.inventory.to_dict()},
                      ensure_ascii=False, indent=2, default=str)


def to_excel(run: Run) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()

    def sheet(title: str, rows: list[dict], widths: dict[str, int]):
        ws = wb.create_sheet(title)
        if not rows:
            ws.append(["Nothing found"])
            return
        ws.append(list(rows[0]))
        for r in rows:
            # a leading "=" in scanned data must not become a formula
            ws.append(["'" + v if isinstance(v, str) and v[:1] in "=+@-" else v for v in r.values()])
        for i, h in enumerate(rows[0], 1):
            ws.cell(1, i).font = Font(bold=True, color="FFFFFF")
            ws.cell(1, i).fill = PatternFill("solid", fgColor="17324D")
            ws.column_dimensions[get_column_letter(i)].width = widths.get(h, 16)
        for row in ws.iter_rows(min_row=2):
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions

    wb.remove(wb.active)
    sheet("Gaps", [{"ID": r.id, "Check": r.title, "Status": r.status, "Severity": r.severity, "Law": ", ".join(r.refs), "Finding": r.summary,
                    "Evidence": "\n".join(r.evidence), "Suggested fix": r.fix, "Penalty ceiling (₹ crore)": r.ceiling_crore, "Owner": "", "Due": ""}
                   for r in run.results], {"Check": 34, "Finding": 44, "Evidence": 60, "Suggested fix": 50})
    sheet("Data map", data_map(run), {"Store": 34, "Why": 46, "Purpose": 26, "Masked sample": 24, "Field": 20})
    sheet("Scanned", [{"Store": a.id, "Kind": a.kind, "Rows or lines": a.rows, "Result": a.error or
                       (f"{len(run.inventory.types_in(a.id))} data types" if run.inventory.types_in(a.id) else "no personal data")}
                      for a in run.inventory.assets], {"Store": 44, "Result": 44})
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def draft_notice(run: Run) -> str:
    """Itemised notice under s.5 and rule 3, in Markdown. Gaps are left as visible blanks for a person to fill."""
    o, n = run.policy.organisation, run.policy.notice
    by_purpose: dict[tuple[str, str], set[str]] = defaultdict(set)
    for f in run.inventory.findings:
        p = run.policy.purpose_for(f.asset)
        if p and p.basis == "employment":
            continue  # staff get their own notice
        by_purpose[(p.purpose if p and p.purpose else "[PURPOSE NOT RECORDED]", p.basis if p else "")].add(f.type)
    k = o.contact
    lines = [f"# Privacy notice: {o.name}", "", "_Draft made from a scan of the systems. Have it reviewed before you publish it._", "",
             "## What we collect and why", "", "| Purpose | Personal data | We rely on |", "|---|---|---|"]
    for (purpose, basis), types in sorted(by_purpose.items()):
        items = ", ".join(TYPES[t].notice_text.removeprefix("your ") for t in sorted(types, key=list(TYPES).index))
        lines.append(f"| {purpose} | {items} | {BASIS.get(basis, '[BASIS NOT RECORDED]')} |")
    lines += ["", "## Your choices and rights", "",
              f"- **Withdraw consent** at any time, as easily as you gave it: {n.withdraw_link or '[ADD LINK]'}",
              f"- **See, correct, complete, update or erase** your data, or **nominate** someone to act for you: {n.rights_link or '[ADD LINK]'}",
              f"- **Raise a grievance**: we answer within {run.policy.rights.grievance_days or '[ADD, 90 OR FEWER]'} days",
              "- **Complain to the Data Protection Board of India** if our answer does not settle it: [ADD LINK]", "",
              "## Contact", "", f"{k.name or '[NAME]'}, {k.email or k.phone or '[EMAIL OR PHONE]'}", ""]
    return "\n".join(lines)


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DPDP gap report: {{ org }}</title><style>
body{font:15px/1.55 system-ui,"Segoe UI",sans-serif;color:#191919;max-width:980px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px;border-bottom:1px solid #ddd;padding-bottom:6px}
.sub{color:#5c6470}.tiles{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}.tile{border:1px solid #dde2e8;border-radius:8px;padding:12px 18px;min-width:120px}
.tile b{display:block;font-size:26px}.gap{border:1px solid #dde2e8;border-radius:8px;padding:14px 18px;margin:12px 0;page-break-inside:avoid}
.gap h3{margin:0 0 4px;font-size:16px}.tag{font-size:12px;border-radius:4px;padding:2px 8px;margin-right:6px;background:#eef1f4}
.critical{background:#b42318;color:#fff}.high{background:#f9d9c7;color:#7a2e0b}.medium{background:#fbeecb;color:#6b4a00}.low{background:#e6ebf0}
pre{background:#f5f7f9;padding:10px 12px;border-radius:6px;overflow:auto;font-size:12.5px}table{border-collapse:collapse;width:100%;font-size:13.5px}
td,th{border-bottom:1px solid #e5e8ec;padding:6px 8px;text-align:left;vertical-align:top}ul{margin:6px 0;padding-left:20px}.wrap{overflow-x:auto}
</style></head><body><h1>DPDP gap report</h1><div class="sub">{{ org }} · as of {{ today }} · {{ days_text }}</div>
<div class="tiles">{% for v, l in tiles %}<div class="tile"><b>{{ v }}</b>{{ l }}</div>{% endfor %}</div>
{% if diff %}<h2>What changed</h2><pre>{{ diff }}</pre>{% endif %}
<h2>Gaps</h2>{% for r in gaps %}<div class="gap"><h3>{{ r.title }}</h3><span class="tag {{ r.severity }}">{{ r.severity }}</span>
<span class="tag">{{ r.id }}</span><span class="tag">{{ r.refs|join(", ") }}</span><p>{{ r.summary }}.</p>
{% if r.evidence %}<ul>{% for e in r.evidence %}<li>{{ e }}</li>{% endfor %}</ul>{% endif %}<p><b>Fix.</b> {{ r.fix }}</p>
{% if r.code %}<pre>{{ r.code }}</pre>{% endif %}</div>{% else %}<p>No gaps found.</p>{% endfor %}
<h2>Needs evidence</h2><ul>{% for r in unknown %}<li><b>{{ r.title }}</b> ({{ r.refs|join(", ") }}): {{ r.summary }}.</li>{% else %}<li>Nothing open.</li>{% endfor %}</ul>
<h2>Passed</h2><ul>{% for r in passed %}<li><b>{{ r.title }}</b>: {{ r.summary }}.</li>{% endfor %}</ul>
<h2>Data map</h2><div class="wrap"><table><tr><th>Store</th><th>Field</th><th>Data</th><th>Values</th><th>Protection</th><th>Sample</th></tr>
{% for d in map %}<tr><td>{{ d.Store }}</td><td>{{ d.Field }}</td><td>{{ d.Data }}</td><td>{{ d.Values }}</td><td>{{ d.Protection }}</td><td>{{ d["Masked sample"] }}</td></tr>{% endfor %}</table></div>
{% if partial %}<h2>Read in part</h2><ul>{% for a, (n, total) in partial.items() %}<li>{{ a }}: {{ "{:,}".format(n) }} of {{ "{:,}".format(total) }} rows, the oldest and the newest</li>{% endfor %}</ul>{% endif %}
{% if errors %}<h2>Not scanned</h2><ul>{% for a in errors %}<li>{{ a.id }}: {{ a.error }}</li>{% endfor %}</ul>{% endif %}
<h2>Law cited</h2><ul>{% for ref, text in cites %}<li><b>{{ ref }}</b> {{ text }}</li>{% endfor %}</ul>
<p class="sub">Sources, checked {{ verified }}: <a href="{{ act.source }}">{{ act.name }}</a>; <a href="{{ rules.source }}">{{ rules.name }}</a>.
This report is a technical aid, not legal advice. A pass means the check found nothing wrong, not that you are compliant.</p></body></html>"""


def days_text(run: Run) -> str:
    d = law.days_left(run.today)
    when = f"{law.main_date():%d %B %Y}".lstrip("0")
    return f"{d} days until the main obligations apply ({when})" if d > 0 else f"main obligations in force since {when}"


def to_html(run: Run, diff: dict | None = None) -> str:
    env = Environment(autoescape=True)
    c = run.counts()
    refs = sorted({x for r in run.results if r.status in (GAP, UNKNOWN) for x in r.refs}, key=list(law.law()["provisions"]).index)
    return env.from_string(_HTML).render(
        diff=changes_text(diff) if diff else "", partial=run.inventory.partly_read(), org=run.policy.organisation.name, today=run.today, days_text=days_text(run), map=data_map(run),
        tiles=[(c[GAP], "gaps"), (c[UNKNOWN], "need evidence"), (c[PASS], "passed"), (c[NA], "not applicable"),
               (len(run.inventory.pii_assets()), "stores with personal data")],
        gaps=[r for r in run.results if r.status == GAP], unknown=[r for r in run.results if r.status == UNKNOWN],
        passed=[r for r in run.results if r.status == PASS], errors=[a for a in run.inventory.assets if a.error],
        cites=[(x, law.cite(x)) for x in refs], act=law.law()["act"], rules=law.law()["rules"], verified=law.law()["verified_on"])
