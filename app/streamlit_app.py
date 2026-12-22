"""dpdpscan dashboard.

    streamlit run app/streamlit_app.py
"""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dpdpscan import law, report  # noqa: E402
from dpdpscan.catalog import RISK_ORDER, TYPES, label, mask  # noqa: E402
from dpdpscan.detect import detect, redact  # noqa: E402
from dpdpscan.fixes import REDACTABLE, erasure_plan, redact_file  # noqa: E402
from dpdpscan.people import find_person  # noqa: E402
from dpdpscan.policy import Policy  # noqa: E402
from dpdpscan.rules import GAP, NA, PASS, UNKNOWN  # noqa: E402
from dpdpscan.runner import gather, run  # noqa: E402
from dpdpscan.sources.files import read_bytes  # noqa: E402

DEMO = ROOT / "data" / "demo"
DEMO_DATE = date(2026, 12, 22)
BLUE, INK, MUTED = "#257de0", "#191919", "#5c6470"
SEV = {"critical": ("#b42318", "#fff"), "high": ("#f9d9c7", "#7a2e0b"), "medium": ("#fbeecb", "#6b4a00"), "low": ("#e6ebf0", "#33404d")}
STAT = {GAP: "Gap", UNKNOWN: "Needs evidence", PASS: "Passed", NA: "Not applicable"}
SAMPLE = """Customer: Priya Nair, mobile 90000 12345
आधार संख्या ९९९९ ४१०५ ७०५८
PAN ABCPN0000K, refund to priya.0042@okaxis
Order 999941057058 is not an Aadhaar number, although the digits match one."""

st.set_page_config(page_title="dpdpscan", layout="wide")
st.markdown("""<style>
.block-container{padding-top:2.6rem;max-width:1180px}
.tile{border:1px solid #dde2e8;border-radius:8px;padding:12px 16px;height:100%}.tile .v{font-size:1.75rem;font-weight:650;line-height:1.2}
.tile .l{color:#5c6470;font-size:.88rem}.tag{font-size:.76rem;border-radius:4px;padding:2px 8px;margin-right:6px;background:#eef1f4;color:#33404d}
</style>""", unsafe_allow_html=True)


def tiles(items: list[tuple[str, str]]) -> None:
    for col, (v, text) in zip(st.columns(len(items)), items):
        col.markdown(f'<div class="tile"><div class="v">{v}</div><div class="l">{text}</div></div>', unsafe_allow_html=True)


def bars(rows: list[tuple[str, int]], y: str, x: str, height: int = 26):
    df = pd.DataFrame(rows, columns=[y, x])
    base = alt.Chart(df).encode(y=alt.Y(f"{y}:N", sort=None, title=None, axis=alt.Axis(labelLimit=260, ticks=False, domain=False, labelPadding=8)),
                                x=alt.X(f"{x}:Q", title=None, axis=None), tooltip=[y, alt.Tooltip(f"{x}:Q", format=",")])
    chart = base.mark_bar(color=BLUE, cornerRadiusEnd=4, height=16) + base.mark_text(align="left", dx=6, color=INK).encode(text=alt.Text(f"{x}:Q", format=","))
    return chart.properties(height=height * len(df) + 10).configure_view(stroke=None).configure_axis(labelColor=INK, labelFontSize=13)


@st.cache_resource(show_spinner="Scanning the sample company")
def demo_run():
    if not (DEMO / "shop.db").exists():
        from data.generate import build

        build(DEMO, 7)
    return run(gather([f"shop=sqlite:///{DEMO}/shop.db"], [f"files={DEMO}/files"]), Policy.load(DEMO / "dpdp.yaml"), DEMO_DATE)


@st.cache_resource(show_spinner="Scanning", max_entries=4)
def upload_run(files: tuple[tuple[str, bytes], ...], manifest: str):
    units, bad = [], []
    for name, data in files:
        try:
            units += read_bytes(name, data, "upload")
        except Exception as exc:
            bad.append(f"{name}: {type(exc).__name__}: {exc}")
    return run(units, Policy.model_validate(yaml.safe_load(manifest) or {})), bad


with st.sidebar:
    st.markdown("### dpdpscan")
    source = st.radio("Data to scan", ["Sample company", "My files"], help="Files are read in memory and not stored.")
    r = None
    if source == "Sample company":
        r = demo_run()
        st.caption("SwasthCart is fictional. All its people and ID numbers are synthetic.")
    else:
        ups = st.file_uploader("Files", accept_multiple_files=True)
        man = st.file_uploader("dpdp.yaml (optional)", type=["yaml", "yml"])
        if ups:
            try:
                r, failed = upload_run(tuple((u.name, u.getvalue()) for u in ups), man.getvalue().decode() if man else "")
                for f in failed:
                    st.error(f"Could not read {f}")
            except ValueError as exc:
                st.error(f"dpdp.yaml has a problem: {exc}")
    page = st.radio("View", ["Gaps", "Data map", "Find a person", "Redact", "Notice and exports", "Law"])
    st.caption("A technical aid, not legal advice.")

if page == "Redact":
    st.title("Redact")
    left, right = st.columns(2)
    text = left.text_area("Text", SAMPLE, height=210)
    style = left.radio("Replace with", ["mask", "tag"], format_func={"mask": "Masked value", "tag": "Type name"}.get, horizontal=True)
    hits = detect(text)
    right.caption("Redacted")
    right.code(redact(text, hits, style), language=None, wrap_lines=True)
    if hits:
        st.dataframe(pd.DataFrame([{"Data": label(m.type), "Masked": mask(m.type, m.value), "Confidence": m.confidence, "Why": m.reason} for m in hits]),
                     hide_index=True, width="stretch")
    st.subheader("Redact a file")
    f = st.file_uploader("File", type=[e[1:] for e in sorted(REDACTABLE)])
    if f:
        st.download_button(f"Download redacted {f.name}", redact_file(f.name, f.getvalue(), style), f"redacted_{f.name}")
    st.stop()

if page == "Law":
    lw = law.law()
    st.title("What the checks cite")
    st.write(f"Checked against the Act and the Rules on {lw['verified_on']:%d %B %Y}. Summaries are ours, so read the source before you rely on one.")
    st.markdown(f"[{lw['act']['name']}]({lw['act']['source']})  \n[{lw['rules']['name']}]({lw['rules']['source']})")
    st.subheader("When it applies")
    st.table(pd.DataFrame([{"Date": f"{c['date']:%d %b %Y}", "What starts": c["what"]} for c in lw["commencement"]]).set_index("Date"))
    for n in lw["notes"]:
        st.markdown(f"- {n}")
    st.subheader("Penalty ceilings")
    st.table(pd.DataFrame([{"Up to": f"₹{p['crore']} crore", "For": p["for"]} for p in lw["penalties"].values()]).set_index("Up to"))
    st.subheader("Provisions")
    st.dataframe(pd.DataFrame(lw["provisions"].items(), columns=["Reference", "Summary"]), hide_index=True, width="stretch")
    st.stop()

if r is None:
    st.title("Scan your files")
    st.write("Upload CSV, Excel, JSON, PDF, Word, email, log, image or zip files in the sidebar. To scan a database, use the command line.")
    st.stop()

inv, counts = r.inventory, r.counts()
by_id = {a.id: a for a in inv.assets}

if page == "Gaps":
    st.title(r.policy.organisation.name if source == "Sample company" else "Your files")
    days = report.days_text(r)
    st.write(days[0].upper() + days[1:] + ".")
    tiles([(counts[GAP], "gaps"), (counts[UNKNOWN], "need evidence"), (counts[PASS], "passed"),
           (f"{len(inv.pii_assets())} of {len(inv.assets)}", "stores with findings"), (f"{sum(f.count for f in inv.findings):,}", "values found")])
    st.write("")
    pick = st.segmented_control("Show", [GAP, UNKNOWN, PASS, NA], format_func=lambda s: f"{STAT[s]} ({counts[s]})", default=GAP) or GAP
    for x in [x for x in r.results if x.status == pick]:
        bg, fg = SEV[x.severity]
        with st.expander(f"**{x.title}**: {x.summary}"):
            tag = f'<span class="tag" style="background:{bg};color:{fg}">{x.severity}</span>' if pick == GAP else ""
            st.markdown(f'{tag}<span class="tag">{x.id}</span><span class="tag">{", ".join(x.refs)}</span>'
                        f'<span class="tag">ceiling ₹{x.ceiling_crore} crore</span>', unsafe_allow_html=True)
            if x.evidence:
                st.markdown("\n".join(f"- {e}" for e in x.evidence).replace("***", "\\*\\*\\*"))
            if x.fix:
                st.markdown(f"**Fix.** {x.fix}")
            if x.code:
                st.code(x.code, language="yaml" if x.code.startswith("systems") else "python" if "import" in x.code else "sql" if ";" in x.code else "bash")
            st.caption("  \n".join(f"{ref}: {law.cite(ref)}" for ref in x.refs))

elif page == "Data map":
    st.title("Where personal data lives")
    df = pd.DataFrame(report.data_map(r))
    if df.empty:
        st.info("No personal data found.")
        st.stop()
    c1, c2, c3 = st.columns(3)
    systems = c1.multiselect("System", sorted(df.System.unique()))
    risks = c2.multiselect("Risk", [k for k in RISK_ORDER if k in set(df.Risk)])
    prot = c3.multiselect("Protection", sorted(df.Protection.unique()))
    for col, val in (("System", systems), ("Risk", risks), ("Protection", prot)):
        if val:
            df = df[df[col].isin(val)]
    left, right = st.columns(2, gap="large")
    stores = Counter({d: g.Store.nunique() for d, g in df.groupby("Data")})
    left.markdown("**Stores holding each type**")
    left.altair_chart(bars(stores.most_common(12), "Data", "Stores"), width="stretch")
    kinds = Counter({s: g.Data.nunique() for s, g in df.groupby("Store")})
    right.markdown("**Types of data in each store**")
    right.altair_chart(bars(kinds.most_common(12), "Store", "Types"), width="stretch")
    st.dataframe(df[["Store", "Field", "Data", "Risk", "Values", "Protection", "In free text", "Masked sample", "Why", "Purpose", "Basis"]],
                 hide_index=True, width="stretch", height=440)
    errors = [a for a in inv.assets if a.error]
    if errors:
        st.warning("Not scanned: " + "; ".join(f"{a.id} ({a.error})" for a in errors))

elif page == "Find a person":
    st.title("Find a person")
    st.write("Answers an access or erasure request. Give any identifier and the search follows linked records and foreign keys.")
    if source == "Sample company":
        import sqlite3

        with sqlite3.connect(DEMO / "shop.db") as db:
            row = db.execute("""SELECT mobile FROM customers c WHERE customer_id < 1121 AND EXISTS (SELECT 1 FROM support_tickets t WHERE t.customer_id = c.customer_id)
                                AND EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.customer_id) LIMIT 1""").fetchone()
        default = row[0] if row else ""
    else:
        default = ""
    q = st.text_input("Phone, email, PAN, Aadhaar or UPI ID", default)
    if q:
        try:
            fp = find_person(r.scanner, inv, [p.strip() for p in q.split(",")])
        except ValueError as exc:
            st.error(str(exc).capitalize())
            st.stop()
        if not fp.records:
            st.info("Nothing found for this identifier.")
            st.stop()
        held = defaultdict(set)
        for f in inv.findings:
            if f.asset in fp.by_asset:
                held[f.asset].add(f.type)
        tiles([(len(fp.records), "records"), (len(fp.by_asset), "stores"), (len(set().union(*held.values())), "types of data in those stores")])
        st.write("")
        st.dataframe(pd.DataFrame([{"Store": a, "Records": len(refs), "Where": ", ".join(ref for ref, _ in refs[:4]) + (" ..." if len(refs) > 4 else ""),
                                    "Reached by": refs[0][1], "Holds": ", ".join(label(t) for t in sorted(held[a], key=list(TYPES).index))}
                                   for a, refs in fp.by_asset.items()]), hide_index=True, width="stretch")
        st.markdown("**Draft erasure plan**")
        st.code(erasure_plan(fp.by_asset, {a.id: a.kind for a in inv.assets}, r.dialects), language="sql")

else:
    st.title("Notice and exports")
    st.write("Files carry masked samples only.")
    c = st.columns(4)
    c[0].download_button("HTML report", report.to_html(r), "dpdp_report.html", width="stretch")
    c[1].download_button("Excel data map", report.to_excel(r), "data_map.xlsx", width="stretch")
    c[2].download_button("JSON", report.to_json(r), "dpdp_report.json", width="stretch")
    c[3].download_button("Notice (Markdown)", report.draft_notice(r), "draft_notice.md", width="stretch")
    with st.container(border=True):
        st.markdown(report.draft_notice(r))
