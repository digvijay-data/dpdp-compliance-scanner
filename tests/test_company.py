"""End to end on the generated company: planted gaps are found, the repaired company is clean, nothing leaks."""

import json
import sqlite3

import pytest

from dpdpscan import law, report
from dpdpscan.fixes import erasure_plan
from dpdpscan.people import find_person
from dpdpscan.rules import GAP, UNKNOWN

from .conftest import TODAY


def test_every_planted_gap_and_no_other(company):
    _, r, truth = company
    assert {x.id for x in r.results if x.status == GAP} == set(truth["gaps"])


def test_repaired_company_has_no_gaps(fixed_company):
    _, r, _ = fixed_company
    assert [x.id for x in r.results if x.status in (GAP, UNKNOWN)] == []


def test_row_level_counts_match_ground_truth(company):
    _, r, truth = company
    c = r.inventory.facts["consent"]
    assert (c["withdrawn_but_held"], c["no_record"]) == (truth["withdrawn"], truth["no_record"])
    assert sum(m["count"] for m in r.inventory.facts["minors"].values()) == truth["minors"]


def _raw_values(out):
    db = sqlite3.connect(out / "shop.db")
    vals = {v for row in db.execute("SELECT full_name, mobile, email, address, aadhaar_no FROM customers") for v in row}
    vals |= {v for row in db.execute("SELECT pan, uan, bank_ac_no FROM employees") for v in row}
    return vals | {v for (v,) in db.execute("SELECT password FROM admin_users")}


def test_reports_never_contain_raw_personal_data(company):
    out, r, _ = company
    from io import BytesIO

    from openpyxl import load_workbook

    wb = load_workbook(BytesIO(report.to_excel(r)))
    cells = " ".join(str(c.value) for ws in wb for row in ws.iter_rows() for c in row)
    blob = "\n".join([report.to_json(r), report.to_html(r), report.draft_notice(r), cells])
    assert [v for v in _raw_values(out) if v in blob] == []


def test_person_lookup_follows_links_across_systems(company):
    out, r, _ = company
    db = sqlite3.connect(out / "shop.db")
    cid, phone, email = db.execute("""SELECT customer_id, mobile, email FROM customers c WHERE customer_id <= 1100
        AND (SELECT count(*) FROM orders o WHERE o.customer_id = c.customer_id) >= 2 LIMIT 1""").fetchone()
    fp = find_person(r.scanner, r.inventory, [f"+91 {phone[:5]} {phone[5:]}"])
    assert fp.by_asset["shop.customers"][0][0] == f"customer_id={cid}"
    n = db.execute("SELECT count(*) FROM orders WHERE customer_id = ?", (cid,)).fetchone()[0]
    assert len(fp.by_asset["shop.orders"]) == n
    # rows two foreign keys away (payments belong to orders)
    assert len(fp.by_asset["shop.payments"]) == n
    assert "files/exports/customers_march_FINAL.csv" in fp.by_asset
    # one person only
    assert len(fp.by_asset["shop.customers"]) == 1


def test_erasure_sql_runs_and_removes_only_that_person(company, tmp_path):
    out, r, _ = company
    src = sqlite3.connect(out / "shop.db")
    db = sqlite3.connect(tmp_path / "copy.db")
    src.backup(db)
    cid, email = db.execute("SELECT customer_id, email FROM customers WHERE customer_id IN (SELECT customer_id FROM orders) LIMIT 1").fetchone()
    before = db.execute("SELECT count(*) FROM customers").fetchone()[0]
    fp = find_person(r.scanner, r.inventory, [email])
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(erasure_plan(fp.by_asset, {a.id: a.kind for a in r.inventory.assets}, r.dialects))
    assert db.execute("SELECT count(*) FROM customers").fetchone()[0] == before - 1
    assert db.execute("SELECT count(*) FROM orders WHERE customer_id = ?", (cid,)).fetchone()[0] == 0
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_unknown_person_and_bad_identifier(company):
    _, r, _ = company
    assert find_person(r.scanner, r.inventory, ["nobody.here@mail.example"]).records == []
    with pytest.raises(ValueError):
        find_person(r.scanner, r.inventory, ["hello"])


def test_masking_view_sql_runs(company):
    out, r, _ = company
    code = next(x.code for x in r.results if x.id == "SEC-1")
    db = sqlite3.connect(out / "shop.db")
    db.execute("BEGIN")
    db.execute(code)
    row = db.execute("SELECT aadhaar_no FROM customers_masked LIMIT 1").fetchone()
    assert row[0].startswith("XXXX") and len(row[0]) == 8
    db.rollback()


def test_commencement_date_and_refs():
    assert law.main_date().isoformat() == "2027-05-13" and law.days_left(TODAY) == 142


def test_every_rule_cites_a_known_provision(company):
    _, r, _ = company
    for x in r.results:
        assert all(law.cite(ref) for ref in x.refs) and x.ceiling_crore in (50, 150, 200, 250)


def test_json_report_is_valid(company):
    assert json.loads(report.to_json(company[1]))["counts"]["gap"] == 20
