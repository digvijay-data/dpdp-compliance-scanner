import io
import json
import os
from datetime import date

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from data.synth import Synth
from dpdpscan.cli import main
from dpdpscan.detect import detect
from dpdpscan.fixes import erasure_plan, redact_file
from dpdpscan.models import Table, Unit
from dpdpscan.people import find_person
from dpdpscan.policy import Policy
from dpdpscan.report import to_html
from dpdpscan.rules import GAP, NA, PASS, UNKNOWN
from dpdpscan.runner import gather, run
from dpdpscan.sources.files import read_bytes, read_path, repair_ocr

s = Synth(33)
TODAY = date(2026, 12, 22)


def status(policy: dict, units=()):
    r = run(list(units), Policy.model_validate(policy), TODAY)
    return {x.id: x.status for x in r.results}


def test_undeclared_facts_are_never_a_pass():
    st = status({})
    assert all(st[i] == UNKNOWN for i in ("SEC-5", "SEC-6", "SEC-7", "BRE-1", "GOV-2", "GOV-3", "SEC-2"))


def test_manifest_typos_are_errors():
    with pytest.raises(ValidationError):
        Policy.model_validate({"breech": {"plan": True}})
    with pytest.raises(ValidationError):
        Policy.model_validate({"notice": {"items": ["ADHAAR"]}})


def test_significant_fiduciary_rule():
    assert status({})["SDF-1"] == NA
    s1 = {"notified": True, "dpo_in_india": True, "independent_auditor": True, "last_dpia": "2026-06-01", "last_audit": "2025-01-01"}
    assert status({"significant": s1})["SDF-1"] == GAP
    assert status({"significant": s1 | {"last_audit": "2026-03-01"}})["SDF-1"] == PASS


def test_third_schedule_threshold():
    org = {"kind": "gaming", "registered_users": 5_000_000}
    sysm = [{"match": "*", "purpose": "play", "basis": "consent", "retention_days": 2000}]
    assert status({"organisation": org, "systems": sysm})["RET-2"] == GAP
    assert status({"organisation": org | {"registered_users": 4_999_999}, "systems": sysm})["RET-2"] == NA


def test_breach_report_hours():
    b = {"plan": True, "notify_people": True}
    assert status({"breach": b | {"board_report_hours": 72}})["BRE-1"] == PASS
    assert status({"breach": b | {"board_report_hours": 96}})["BRE-1"] == GAP


def test_weak_hash_is_a_gap():
    import hashlib

    t = Table("users", {"aadhaar": [hashlib.sha256(s.aadhaar().encode()).hexdigest() for _ in range(10)]})
    assert status({}, [Unit("db.users", "db", "database", t)])["SEC-8"] == GAP


def test_eighteenth_birthday_is_not_a_minor():
    dobs = ["2008-12-22", "2008-12-23"]
    r = run([Unit("db.u", "db", "database", Table("u", {"dob": dobs, "full_name": [s.name(), s.name()]}))], None, TODAY)
    assert r.inventory.facts["minors"]["db.u"]["count"] == 1


def test_csv_without_header_and_semicolons():
    data = "\n".join(f"{s.name()};{s.phone()};{s.email('Ravi Rao')}" for _ in range(12)).encode()
    u = next(iter(read_bytes("x.csv", data, "f")))
    assert u.table.rows == 12 and list(u.table.columns)[0] == "column_1"


def test_json_lines_and_nested():
    data = "\n".join(json.dumps({"user": {"email": s.email("Asha Rao")}}) for _ in range(3)).encode()
    assert list(next(iter(read_bytes("x.jsonl", data, "f"))).table.columns) == ["user.email"]


def test_unreadable_files_are_reported_not_hidden(tmp_path):
    (tmp_path / "broken.pdf").write_bytes(b"%PDF-1.4 nope")
    (tmp_path / "ok.txt").write_text("nothing here")
    units = {u.asset_id: u for u in read_path(tmp_path, "f")}
    assert units["f/broken.pdf"].meta["error"] and "error" not in units["f/ok.txt"].meta


def test_ocr_repair_only_after_a_label():
    assert repair_ocr("PAN: ABCPKOO1OZ") == "PAN: ABCPK0010Z"
    assert repair_ocr("Code ABCPKOO1OZ") == "Code ABCPKOO1OZ"


@pytest.mark.parametrize("ext", ["txt", "csv", "json", "xlsx", "docx"])
def test_redacted_copies_are_clean(ext):
    name, phone, aad = s.name(), s.phone(), s.aadhaar()
    buf = io.BytesIO()
    if ext == "xlsx":
        from openpyxl import Workbook

        wb = Workbook()
        wb.active.append(["Name", "Mobile", "Aadhaar"])
        wb.active.append([name, int(phone), int(aad)])
        wb.save(buf)
    elif ext == "docx":
        from docx import Document

        d = Document()
        d.add_paragraph(f"Name: {name}")
        row = d.add_table(rows=1, cols=2).rows[0].cells
        row[0].text, row[1].text = "Mobile", phone
        d.add_paragraph(f"Aadhaar {aad}")
        d.save(buf)
    else:
        buf.write({"txt": f"Name: {name}\nMobile: {phone}\nAadhaar: {aad}", "csv": f"Name,Mobile,Aadhaar\n{name},{phone},{aad}\n",
                   "json": json.dumps({"name": name, "mobile": phone, "aadhaar": aad})}[ext].encode())
    out = redact_file(f"a.{ext}", buf.getvalue())
    unit = next(iter(read_bytes(f"a.{ext}", out, "f")))
    text = "\n".join(unit.lines or [str(v) for c in unit.table.columns.values() for v in c])
    assert not any(v in text for v in (name, phone, aad)), text


def test_redact_refuses_unsupported_types():
    with pytest.raises(ValueError):
        redact_file("scan.pdf", b"x")


def test_cli_fail_on_and_outputs(company, tmp_path, capsys):
    out, _, _ = company
    args = ["scan", "--db", f"shop=sqlite:///{out}/shop.db", "--policy", str(out / "dpdp.yaml"), "--today", "2026-12-22"]
    assert main([*args, "--out", str(tmp_path / "r")]) == 0
    assert {p.name for p in (tmp_path / "r").iterdir()} == {"report.html", "report.json", "data_map.xlsx", "draft_notice.md"}
    assert main([*args, "--fail-on", "critical"]) == 1
    assert "CHD-1" in capsys.readouterr().out


def test_missing_sqlite_file_is_an_error_not_a_new_file(tmp_path):
    with pytest.raises(Exception):
        gather([f"sqlite:///{tmp_path}/typo.db"], [])
    assert not (tmp_path / "typo.db").exists()


@pytest.mark.skipif(not os.environ.get("DPDPSCAN_TEST_PG"), reason="set DPDPSCAN_TEST_PG to a scratch PostgreSQL URL")
def test_postgres(company):
    url = os.environ["DPDPSCAN_TEST_PG"]
    eng = create_engine(url)
    with eng.begin() as c:
        c.execute(text("DROP SCHEMA IF EXISTS crm CASCADE"))
        c.execute(text("CREATE SCHEMA crm"))
        c.execute(text('CREATE TABLE crm."Leads" (id serial PRIMARY KEY, mobile text, aadhaar text, dob date)'))
        for _ in range(20):
            c.execute(text('INSERT INTO crm."Leads" (mobile, aadhaar, dob) VALUES (:m, :a, :d)'), {"m": s.phone(), "a": s.aadhaar(), "d": date(2012, 1, 1)})
    r = run(gather([f"pg={url}"], []), None, TODAY)
    got = {(f.asset, f.field, f.type) for f in r.inventory.findings}
    assert {("pg.crm.Leads", "mobile", "PHONE"), ("pg.crm.Leads", "aadhaar", "AADHAAR"), ("pg.crm.Leads", "dob", "DOB")} <= got
    assert r.inventory.facts["minors"]["pg.crm.Leads"]["count"] == 20
    view = next(x.code for x in r.results if x.id == "SEC-1").split("\n\n")[0]
    with eng.connect() as c:
        c.execute(text(view))
        assert c.execute(text('SELECT aadhaar FROM "Leads_masked" LIMIT 1')).scalar_one().startswith("XXXX")
        c.rollback()


@pytest.mark.skipif(not os.environ.get("DPDPSCAN_TEST_MYSQL"), reason="set DPDPSCAN_TEST_MYSQL to a scratch MySQL URL")
def test_mysql():
    url = os.environ["DPDPSCAN_TEST_MYSQL"]
    eng, phones = create_engine(url), [s.phone() for _ in range(20)]
    with eng.begin() as c:
        for t in ("orders", "customers"):
            c.execute(text(f"DROP TABLE IF EXISTS {t}"))
        c.execute(text("CREATE TABLE customers (id INT AUTO_INCREMENT PRIMARY KEY, mobile VARCHAR(20), aadhaar CHAR(12), dob DATE)"))
        c.execute(text("CREATE TABLE orders (id INT AUTO_INCREMENT PRIMARY KEY, customer_id INT, FOREIGN KEY (customer_id) REFERENCES customers(id))"))
        for i, p in enumerate(phones, 1):
            c.execute(text("INSERT INTO customers (mobile, aadhaar, dob) VALUES (:m, :a, '2012-01-01')"), {"m": p, "a": s.aadhaar()})
            c.execute(text("INSERT INTO orders (customer_id) VALUES (:i)"), {"i": i})
    r = run(gather([f"my={url}"], []), None, TODAY)
    base = r.inventory.assets[0].id.rsplit(".", 1)[0]
    assert {("mobile", "PHONE"), ("aadhaar", "AADHAAR"), ("dob", "DOB")} <= {(f.field, f.type) for f in r.inventory.findings if f.asset == f"{base}.customers"}
    fp = find_person(r.scanner, r.inventory, [phones[4]])
    assert {k: v[0][0] for k, v in fp.by_asset.items()} == {f"{base}.customers": "id=5", f"{base}.orders": "id=5"}
    plan = erasure_plan(fp.by_asset, {x.id: x.kind for x in r.inventory.assets}, r.dialects)
    with eng.begin() as c:
        c.execute(text(next(x.code for x in r.results if x.id == "SEC-1").replace("CREATE VIEW", "CREATE OR REPLACE VIEW")))
        assert c.execute(text("SELECT aadhaar FROM customers_masked LIMIT 1")).scalar_one().startswith("XXXX")
        c.execute(text("DROP VIEW customers_masked"))
        for line in plan.splitlines():
            if line.startswith("DELETE"):
                c.execute(text(line))
        assert c.execute(text("SELECT count(*), sum(id = 5) FROM customers")).one() == (19, 0)


def _big_shop(path, n=300):
    eng = create_engine(f"sqlite:///{path}")
    rows = [{"id": f"{i:04d}", "m": s.phone()} for i in range(n)]
    with eng.begin() as c:
        c.execute(text("CREATE TABLE customers (id TEXT PRIMARY KEY, mobile TEXT)"))
        c.execute(text("INSERT INTO customers VALUES (:id, :m)"), rows)
    return rows


def test_a_person_is_searched_in_every_row_or_the_answer_says_so(tmp_path, capsys):
    rows = _big_shop(tmp_path / "shop.db")
    args = ["person", "--db", f"shop=sqlite:///{tmp_path}/shop.db", "--id", rows[150]["m"]]
    assert main(args) == 0 and "id=0150" in capsys.readouterr().out
    assert main([*args, "--max-rows", "50"]) == 2
    got = capsys.readouterr()
    assert "50 of 300 rows read" in got.out and "INCOMPLETE" in got.err


def test_large_tables_are_read_from_both_ends(tmp_path):
    _big_shop(tmp_path / "shop.db")
    (u,) = gather([f"shop=sqlite:///{tmp_path}/shop.db"], [], 50)
    assert u.table.columns["id"][0] == "0000" and u.table.columns["id"][-1] == "0299" and u.table.rows == 50
    r = run([u], None, TODAY)
    assert r.inventory.partly_read() == {"shop.customers": (50, 300)} and "Read in part" in to_html(r)


def test_erasure_does_not_confuse_0042_with_42(tmp_path):
    eng = create_engine("sqlite://")
    sql = erasure_plan({"shop.customers": [("id=0042", "given identifier")]}, {"shop.customers": "database"}, {"shop.customers": "sqlite"})
    with eng.begin() as c:
        c.execute(text("CREATE TABLE customers (id TEXT PRIMARY KEY)"))
        c.execute(text("INSERT INTO customers VALUES ('42'), ('0042')"))
        c.execute(text(next(x for x in sql.splitlines() if x.startswith("DELETE"))))
        assert c.execute(text("SELECT id FROM customers")).scalars().all() == ["42"]


def test_half_a_consent_log_is_not_judged():
    log = Table("consents", {"cid": ["1"], "status": ["withdrawn"]}, total_rows=9)
    people = Table("customers", {"cid": ["1"], "mobile": [s.phone()]})
    st = status({"consent_log": {"table": "db.consents", "people": "db.customers", "subject": "cid", "status": "status", "withdrawn": "withdrawn"}},
                [Unit("db.consents", "db", "database", log), Unit("db.customers", "db", "database", people)])
    assert st["CON-1"] == st["CON-2"] == UNKNOWN


@pytest.mark.skipif(not os.environ.get("DPDPSCAN_TEST_PG"), reason="set DPDPSCAN_TEST_PG to a scratch PostgreSQL URL")
def test_a_table_without_permission_is_reported_and_the_rest_is_scanned():
    eng = create_engine(os.environ["DPDPSCAN_TEST_PG"])
    with eng.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS a_payroll, leads"))
        c.execute(text("DROP ROLE IF EXISTS dpdp_reader"))
        c.execute(text("CREATE TABLE a_payroll (id int PRIMARY KEY)"))
        c.execute(text("CREATE TABLE leads (id serial PRIMARY KEY, mobile text)"))
        for _ in range(5):
            c.execute(text("INSERT INTO leads (mobile) VALUES (:m)"), {"m": s.phone()})
        c.execute(text("CREATE ROLE dpdp_reader LOGIN PASSWORD 'reader'"))
        c.execute(text("GRANT SELECT ON leads TO dpdp_reader"))
    url = make_url(os.environ["DPDPSCAN_TEST_PG"]).set(username="dpdp_reader", password="reader").render_as_string(hide_password=False)
    units = {u.asset_id: u for u in gather([f"crm={url}"], [])}
    assert "permission denied" in units["crm.a_payroll"].meta["error"] and units["crm.leads"].table.rows == 5


def test_since_lists_what_is_new_and_what_is_fixed(tmp_path, capsys):
    folder, out = tmp_path / "files", tmp_path / "out"
    folder.mkdir()
    (folder / "app.log").write_text(f"login ok mobile {s.phone()}\n")
    args = ["scan", "--path", f"files={folder}", "--out", str(out)]
    assert main(args) == 0
    old = tmp_path / "old.json"
    old.write_bytes((out / "report.json").read_bytes())
    assert main([*args, "--since", str(old), "--fail-on-new"]) == 0 and "Nothing changed" in capsys.readouterr().out
    (folder / "app.log").write_text("login ok\n")
    (folder / "export.csv").write_text("name,aadhaar\n" + "".join(f"{s.name()},{s.aadhaar()}\n" for _ in range(8)))
    assert main([*args, "--since", str(old), "--fail-on-new"]) == 1
    text_ = capsys.readouterr().out
    assert "new store    files/export.csv" in text_ and "fixed        SEC-2" in text_ and "gone         files/app.log" in text_
    assert "What changed" in (out / "report.html").read_text()


def test_detect_is_stable_on_large_text():
    assert len(detect(("hello world 12345 " * 2000) + s.phone() + " mobile")) <= 1
