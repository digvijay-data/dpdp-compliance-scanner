import io
import json
import os
from datetime import date

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine, text

from data.synth import Synth
from dpdpscan.cli import main
from dpdpscan.detect import detect
from dpdpscan.fixes import redact_file
from dpdpscan.models import Table, Unit
from dpdpscan.policy import Policy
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


def test_detect_is_stable_on_large_text():
    assert len(detect(("hello world 12345 " * 2000) + s.phone() + " mobile")) <= 1
