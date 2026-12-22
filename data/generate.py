"""Build a fictional company with known privacy gaps, and the same company after the gaps are fixed.

    python data/generate.py --out data/demo --seed 7            # with gaps
    python data/generate.py --out /tmp/fixed --seed 7 --fixed   # after remediation

Writes shop.db, files/, dpdp.yaml and truth.json (what the scanner is expected to find).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import shutil
import sqlite3
import sys
import zipfile
from datetime import date, timedelta
from email.message import EmailMessage
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from data.synth import CONDITIONS, Synth  # noqa: E402

TODAY = date(2026, 12, 22)
ORG = "SwasthCart Retail Pvt Ltd"
SCHEMA = """
CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, full_name TEXT, mobile TEXT, email TEXT, dob TEXT, gender TEXT, address TEXT,
  {aadhaar} TEXT, guardian_consent INTEGER, marketing_opt_in INTEGER, last_active TEXT);
CREATE TABLE orders (order_id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(customer_id), order_ref TEXT, amount REAL,
  placed_at TEXT, delivery_address TEXT, upi_id TEXT);
CREATE TABLE prescriptions (rx_id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(customer_id), diagnosis TEXT, medicine TEXT,
  doctor_name TEXT, issued_on TEXT);
CREATE TABLE support_tickets (ticket_id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(customer_id), message TEXT, created_at TEXT);
CREATE TABLE payments (payment_id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(order_id), utr TEXT, gateway_ref TEXT, card_no TEXT, status TEXT);
CREATE TABLE vendors (vendor_id INTEGER PRIMARY KEY, firm_name TEXT, owner_name TEXT, pan TEXT, gstin TEXT, bank_account_no TEXT, ifsc TEXT);
CREATE TABLE employees (emp_id INTEGER PRIMARY KEY, name TEXT, work_email TEXT, pan TEXT, uan TEXT, bank_ac_no TEXT, monthly_salary INTEGER);
CREATE TABLE admin_users (user_id INTEGER PRIMARY KEY, username TEXT, {password} TEXT);
CREATE TABLE consent_log (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(customer_id), purpose TEXT, status TEXT, logged_at TEXT);
CREATE TABLE products (sku TEXT PRIMARY KEY, product_name TEXT, barcode TEXT, batch_no TEXT, price REAL);
"""
PRODUCTS = ["Aashirvaad Atta 5kg", "Toned Milk 1L", "Basmati Rice 5kg", "Paneer 200g", "Turmeric Powder 200g", "Paracetamol 650mg Strip",
            "Glucose Biscuits", "Ragi Flour 1kg", "Vitamin C Tablets", "Green Tea 100 Bags", "Mustard Oil 1L", "Hand Wash Refill"]
MEDS = ["Metformin 500mg", "Amlodipine 5mg", "Levothyroxine 50mcg", "Salbutamol inhaler", "Folic acid 5mg", "Iron tablets"]


def tok(v: str) -> str:
    return "tok_" + hashlib.sha256(v.encode()).hexdigest()[:20]


def build(out: Path, seed: int = 7, fixed: bool = False, n: int = 400) -> dict:
    s = Synth(seed)
    r = s.r
    if out.exists():
        shutil.rmtree(out)
    files = out / "files"
    files.mkdir(parents=True)
    db = sqlite3.connect(out / "shop.db")
    db.executescript(SCHEMA.format(aadhaar="aadhaar_ref" if fixed else "aadhaar_no", password="password_hash" if fixed else "password"))

    people, tickets, orders = [], [], 0
    for cid in range(1001, 1001 + n):
        name = s.name()
        minor = r.random() < 0.04
        born = s.day(date(2010, 1, 1), date(2015, 1, 1)) if minor else s.day(date(1955, 1, 1), date(2005, 1, 1))
        active = s.day(TODAY - timedelta(days=1000), TODAY) if fixed or r.random() > 0.12 else s.day(date(2019, 1, 1), date(2022, 12, 1))
        p = dict(id=cid, name=name, phone=s.phone(), email=s.email(name), dob=born, address=s.address(), aadhaar=s.aadhaar(), minor=minor, active=active,
                 upi=s.upi(name))
        if not fixed and r.random() < 0.02:
            p["aadhaar"] = p["aadhaar"][:-1] + str((int(p["aadhaar"][-1]) + 3) % 10)  # typed wrongly
        people.append(p)
    withdrawn = set() if fixed else {p["id"] for p in r.sample(people, 18)}
    no_record = set() if fixed else {p["id"] for p in r.sample([p for p in people if p["id"] not in withdrawn], 25)}

    for p in people:
        db.execute("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
            p["id"], p["name"], p["phone"], p["email"], p["dob"].isoformat(), r.choice(["F", "M"]), p["address"],
            tok(p["aadhaar"]) if fixed else p["aadhaar"], int(fixed and p["minor"]), int(r.random() < 0.6 and not (fixed and p["minor"])), p["active"].isoformat()))
        if p["id"] not in no_record:
            db.execute("INSERT INTO consent_log (customer_id, purpose, status, logged_at) VALUES (?,?,?,?)",
                       (p["id"], "orders and delivery", "granted", (p["active"] - timedelta(days=30)).isoformat()))
        if p["id"] in withdrawn:
            db.execute("INSERT INTO consent_log (customer_id, purpose, status, logged_at) VALUES (?,?,?,?)",
                       (p["id"], "orders and delivery", "withdrawn", (p["active"] + timedelta(days=1)).isoformat()))
        for _ in range(r.randint(0, 4)):
            orders += 1
            ref = "2026" + s.digits(8)
            db.execute("INSERT INTO orders VALUES (?,?,?,?,?,?,?)", (orders, p["id"], ref, round(r.uniform(99, 4200), 2),
                       s.day(p["active"] - timedelta(days=20), p["active"]).isoformat(), p["address"], p["upi"]))
            card = s.card()
            db.execute("INSERT INTO payments (order_id, utr, gateway_ref, card_no, status) VALUES (?,?,?,?,?)",
                       (orders, "6" + s.digits(11), s.digits(16), "XXXX XXXX XXXX " + card[-4:], r.choice(["paid", "paid", "refunded"])))
        if r.random() < 0.2:
            db.execute("INSERT INTO prescriptions (customer_id, diagnosis, medicine, doctor_name, issued_on) VALUES (?,?,?,?,?)",
                       (p["id"], r.choice(CONDITIONS), r.choice(MEDS), "Dr " + s.name(), p["active"].isoformat()))
        if r.random() < 0.3:
            order_ref = "2026" + s.digits(8)
            msgs = [f"My order {order_ref} has not arrived, please check.", "Paneer was past its best before date. Need a refund.",
                    f"Refund for invoice {s.digits(10)} is still pending.", "App shows error 500 when I open the cart.",
                    f"UTR {s.digits(12)} is paid but the order says failed."]
            if not fixed:
                msgs += [f"KYC is stuck. My Aadhaar is {p['aadhaar'][:4]} {p['aadhaar'][4:8]} {p['aadhaar'][8:]}, please verify.",
                         f"Refund to a/c {s.account()} IFSC {s.ifsc()}, name {p['name']}.", f"PAN for the invoice is {s.pan(p['name'].split()[-1])}."]
            tickets.append((p["id"], r.choice(msgs), p["active"].isoformat()))
    db.executemany("INSERT INTO support_tickets (customer_id, message, created_at) VALUES (?,?,?)", tickets)
    for _ in range(40):
        owner = s.name()
        pan = s.pan(owner.split()[-1]) if r.random() < 0.6 else s.company_pan()
        sole = pan[3] == "P"
        acct = s.account()
        db.execute("INSERT INTO vendors (firm_name, owner_name, pan, gstin, bank_account_no, ifsc) VALUES (?,?,?,?,?,?)", (
            f"{owner.split()[-1]} {r.choice(['Traders', 'Foods', 'Enterprises', 'Agro'])}{'' if sole else ' Pvt Ltd'}", owner,
            tok(pan) if fixed else pan, s.gstin(pan), tok(acct) if fixed else acct, s.ifsc()))
    staff = []
    for _ in range(30):
        name = s.name()
        e = (name, s.email(name), s.pan(name.split()[-1]), "10" + s.digits(10), s.account(), r.randint(18, 160) * 1000)
        staff.append(e)
        db.execute("INSERT INTO employees (name, work_email, pan, uan, bank_ac_no, monthly_salary) VALUES (?,?,?,?,?,?)",
                   (e[0], e[1], tok(e[2]) if fixed else e[2], e[3], tok(e[4]) if fixed else e[4], e[5]))
    for u in ["admin", "ops", "warehouse", "finance", "support1", "support2"]:
        pw = u.title() + "@" + s.digits(4)
        db.execute("INSERT INTO admin_users (username, %s) VALUES (?,?)" % ("password_hash" if fixed else "password"),
                   (u, "pbkdf2_sha256$1000$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), u.encode(), 1000).hex() if fixed else pw))
    for i, prod in enumerate(PRODUCTS):
        db.execute("INSERT INTO products VALUES (?,?,?,?,?)", (f"ABCPK{1200 + i}Z", prod, "890" + s.digits(10), "9" + s.digits(9), r.randint(20, 900)))
    db.commit()
    db.close()

    _files(files, s, people, staff, fixed)
    (out / "dpdp.yaml").write_text(yaml.safe_dump(manifest(fixed), sort_keys=False, allow_unicode=True))
    truth = expected(fixed)
    truth["minors"] = sum(p["minor"] for p in people)
    truth["withdrawn"], truth["no_record"] = len(withdrawn), len(no_record)
    (out / "truth.json").write_text(json.dumps(truth, indent=1))
    return truth


def _csv(rows: list[list]) -> str:
    import csv

    b = io.StringIO()
    csv.writer(b, lineterminator="\n").writerows(rows)
    return b.getvalue()


def _files(d: Path, s: Synth, people: list[dict], staff: list, fixed: bool) -> None:
    r = s.r
    for sub in ("logs", "catalogue", "docs", "exports", "hr", "vendors", "support", "integrations"):
        (d / sub).mkdir()
    (d / "catalogue" / "products.csv").write_text(_csv([["sku", "product", "ean", "stock"]] + [[f"SKU{i:04d}", p, "890" + s.digits(10), r.randint(0, 400)]
                                                                                               for i, p in enumerate(PRODUCTS)]))
    (d / "docs" / "returns_policy.md").write_text("# Returns policy\n\nReturn unopened items within 7 days. Write to support@swasthcart.example or call "
                                                  "1800 200 0000.\nMedicines for diabetes and asthma cannot be returned once opened.\nSwasthCart Retail Pvt Ltd, "
                                                  "CIN U52100UP2019PTC123456.\n")
    log = []
    for i in range(300):
        p = r.choice(people)
        ts = f"2026-12-{r.randint(1, 21):02d}T{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:00Z"
        line = f"{ts} INFO checkout request_id={s.digits(12)} client_ip={s.ip()} status=200 ms={r.randint(20, 900)}"
        if not fixed and i % 12 == 0:
            line = f"{ts} DEBUG otp sent mobile={p['phone']} email={p['email']}"
        log.append(line)
    (d / "logs" / "app.log").write_text("\n".join(log) + "\n")
    if fixed:
        for sub in ("exports", "hr", "vendors", "support", "integrations"):
            (d / sub).rmdir()
        return

    (d / "exports" / "customers_march_FINAL.csv").write_text(_csv(
        [["Name", "Contact", "Mail", "UID", "City"]] + [[p["name"], "+91 " + p["phone"], p["email"], p["aadhaar"], p["address"].split(", ")[-1]] for p in people[:120]]))
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "Nov 2026"
    ws.append([f"{ORG}: payroll, November 2026"])
    ws.append(["Employee", "PAN", "Bank A/C No", "IFSC", "Net Pay"])
    for e in staff:
        ws.append([e[0], e[2], e[4], s.ifsc(), e[5]])
    wb.save(d / "hr" / "payroll_nov_2026.xlsx")

    name, p = s.name(), people[3]
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    c = canvas.Canvas(str(d / "hr" / "offer_letter.pdf"), pagesize=A4, invariant=1)
    for i, ln in enumerate([ORG, "", f"Dear {name},", "", "We are pleased to offer you the role of Store Executive.", f"PAN: {s.pan(name.split()[-1])}",
                            f"Date of birth: {s.day(date(1985, 1, 1), date(2000, 1, 1)):%d/%m/%Y}", f"Address: {s.address()}", f"Mobile: +91 {s.phone()}",
                            "Monthly salary: Rs 32,000", "", "Regards,", "HR Team"]):
        c.drawString(70, 780 - i * 20, ln)
    c.save()

    from docx import Document

    doc = Document()
    doc.add_heading("Supply agreement", 1)
    owner = s.name()
    doc.add_paragraph(f"This agreement is between {ORG} and Shri {owner}, resident of {s.address()}.")
    t = doc.add_table(rows=0, cols=2)
    for k, v in [("PAN", s.pan(owner.split()[-1])), ("Mobile", s.phone()), ("Bank account no", s.account()), ("IFSC", s.ifsc())]:
        row = t.add_row().cells
        row[0].text, row[1].text = k, v
    doc.save(d / "vendors" / "supply_agreement.docx")

    from PIL import Image, ImageDraw, ImageFilter, ImageFont

    im = Image.new("L", (1240, 620), 246)
    dr = ImageDraw.Draw(im)
    font = ImageFont.load_default(size=34)
    who = s.name()
    for i, ln in enumerate(["VENDOR ONBOARDING FORM (SAMPLE)", f"Name: {who}", f"Aadhaar No: {s.aadhaar(True)}", f"PAN: {s.pan(who.split()[-1])}",
                            f"Mobile: +91 {s.phone()}", f"Address: {s.address()}"]):
        dr.text((70, 50 + i * 82), ln, fill=30, font=font)
    im.rotate(0.6, fillcolor=246, resample=Image.Resampling.BICUBIC).filter(ImageFilter.GaussianBlur(0.7)).save(d / "vendors" / "onboarding_form_scan.png")

    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = p["email"], "support@swasthcart.example", "Wrong medicine delivered"
    m["Date"] = "Mon, 07 Dec 2026 10:15:00 +0530"
    m.set_content(f"Hello,\n\nI am {p['name']}. My mother has diabetes and the order was wrong.\nCall me on {p['phone'][:5]} {p['phone'][5:]}.\n")
    (d / "support" / "complaint.eml").write_bytes(m.as_bytes())
    (d / "integrations" / "payment_webhook.json").write_text(json.dumps({"event": "payment.captured", "items": [
        {"id": f"pay_{s.digits(8)}", "amount": 499, "customer": {"contact": "+91" + q["phone"], "email": q["email"]}, "vpa": q["upi"],
         "card": s.card()} for q in people[40:55]]}, indent=1))
    with zipfile.ZipFile(d / "exports" / "old_leads.zip", "w") as z:
        info = zipfile.ZipInfo("leads_2021.txt", (2021, 5, 1, 0, 0, 0))
        z.writestr(info, "\n".join(f"{(q := s.name())}, {s.phone()}, {s.email(q)}" for _ in range(20)))


def manifest(fixed: bool) -> dict:
    held = ["NAME", "PHONE", "EMAIL", "DOB", "GENDER", "ADDRESS"]
    if not fixed:
        return {
            "organisation": {"name": ORG, "kind": "ecommerce", "registered_users": 240000},
            "notice": {"url": "https://swasthcart.example/privacy", "items": held, "standalone": False, "withdraw_link": "",
                       "rights_link": "https://swasthcart.example/privacy#rights", "complaint_info": False},
            "consent_log": {"table": "shop.consent_log", "subject": "customer_id", "status": "status", "at": "logged_at", "people": "shop.customers"},
            "systems": [
                {"match": "shop.customers", "purpose": "Orders and delivery", "basis": "consent", "needs": ["NAME", "PHONE", "EMAIL", "ADDRESS", "DOB"],
                 "retention_days": 1095, "date_column": "last_active", "owner": "Customer team"},
                {"match": "shop.orders", "purpose": "Orders and delivery", "basis": "consent", "needs": ["ADDRESS", "UPI"], "owner": "Customer team"},
                {"match": "shop.support_tickets", "purpose": "Customer support", "basis": "consent", "owner": "Support"},
                {"match": "shop.employees", "purpose": "Payroll", "basis": "employment", "owner": "HR"},
                {"match": "files/logs/*", "purpose": "Debugging and security", "basis": "consent", "owner": "Engineering"}],
            "processors": [{"name": "Pigeon Couriers", "service": "delivery", "contract": True, "security_clause": False},
                           {"name": "MailMitra", "service": "marketing email", "contract": False, "region": "SG"},
                           {"name": "Hosting", "service": "servers", "contract": True, "security_clause": True}],
            "security": {"access_control": True, "log_monitoring": True, "log_retention_days": 90, "backups": True},
            "breach": {"plan": False},
            "rights": {"access": True, "correction": True, "erasure": False, "grievance_days": 60}}
    def system(match, purpose, basis, needs, date_col="", days=1095):
        return {"match": match, "purpose": purpose, "basis": basis, "needs": needs, "retention_days": days, "date_column": date_col, "owner": "Data office"}
    return {
        "organisation": {"name": ORG, "kind": "ecommerce", "registered_users": 240000,
                         "contact": {"name": "Data Protection Desk", "email": "privacy@swasthcart.example", "published_at": "https://swasthcart.example/privacy"}},
        "notice": {"url": "https://swasthcart.example/privacy", "items": held + ["AADHAAR", "UPI", "HEALTH", "IP"], "standalone": True,
                   "withdraw_link": "https://swasthcart.example/consent", "rights_link": "https://swasthcart.example/rights", "complaint_info": True},
        "consent_log": {"table": "shop.consent_log", "subject": "customer_id", "status": "status", "at": "logged_at", "people": "shop.customers"},
        "systems": [
            system("shop.customers", "Orders, delivery and age checks", "consent", held + ["AADHAAR"], "last_active"),
            system("shop.orders", "Orders and delivery", "consent", ["ADDRESS", "UPI"], "placed_at"),
            system("shop.prescriptions", "Dispensing medicines", "consent", ["HEALTH", "NAME"], "issued_on"),
            system("shop.support_tickets", "Customer support", "consent", ["NAME", "PHONE"], "created_at"),
            system("shop.payments", "Payment records", "legal", ["CARD"], days=2920),
            system("shop.vendors", "Vendor payments", "legal", ["NAME", "PAN", "GSTIN", "BANK_ACCOUNT"], days=2920),
            system("shop.employees", "Payroll", "employment", ["NAME", "EMAIL", "PAN", "UAN", "BANK_ACCOUNT", "SALARY"], days=2920),
            system("shop.admin_users", "Staff access", "employment", ["CREDENTIAL"], days=365),
            system("files/logs/*", "Security monitoring", "legal", ["IP"], days=365)],
        "processors": [{"name": "Pigeon Couriers", "service": "delivery", "contract": True, "security_clause": True}],
        "security": {"access_control": True, "log_monitoring": True, "log_retention_days": 400, "backups": True},
        "breach": {"plan": True, "notify_people": True, "board_report_hours": 48},
        "rights": {"access": True, "correction": True, "erasure": True, "nomination": True, "grievance_days": 30},
        "children": {"parental_consent": True, "tracking_or_ads": False}}


def expected(fixed: bool) -> dict:
    """Ground truth: every personal-data column, and the gaps that were planted."""
    db = {"shop.customers": {"full_name": "NAME", "mobile": "PHONE", "email": "EMAIL", "dob": "DOB", "gender": "GENDER", "address": "ADDRESS",
                             "aadhaar_ref" if fixed else "aadhaar_no": "AADHAAR"},
          "shop.orders": {"delivery_address": "ADDRESS", "upi_id": "UPI"},
          "shop.prescriptions": {"diagnosis": "HEALTH", "medicine": "HEALTH", "doctor_name": "NAME"},
          "shop.payments": {"card_no": "CARD"},
          "shop.vendors": {"owner_name": "NAME", "pan": "PAN", "gstin": "GSTIN", "bank_account_no": "BANK_ACCOUNT"},
          "shop.employees": {"name": "NAME", "work_email": "EMAIL", "pan": "PAN", "uan": "UAN", "bank_ac_no": "BANK_ACCOUNT", "monthly_salary": "SALARY"},
          "shop.admin_users": {"password_hash" if fixed else "password": "CREDENTIAL"}}
    if fixed:
        return {"columns": db, "gaps": []}
    db |= {"files/exports/customers_march_FINAL.csv": {"Name": "NAME", "Contact": "PHONE", "Mail": "EMAIL", "UID": "AADHAAR"},
           "files/hr/payroll_nov_2026.xlsx#Nov 2026": {"Employee": "NAME", "PAN": "PAN", "Bank A/C No": "BANK_ACCOUNT", "Net Pay": "SALARY"},
           "files/integrations/payment_webhook.json#items": {"customer.contact": "PHONE", "customer.email": "EMAIL", "vpa": "UPI", "card": "CARD"}}
    gaps = ["SEC-1", "SEC-2", "SEC-3", "SEC-4", "SEC-6", "SEC-7", "LAW-1", "LAW-2", "NOT-1", "NOT-2", "CON-1", "CON-2", "RET-1", "ACC-1",
            "COP-1", "CHD-1", "CHD-2", "BRE-1", "GOV-1", "GOV-2"]
    return {"columns": db, "gaps": gaps}


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--seed", type=int, default=7)
    a.add_argument("--fixed", action="store_true")
    a = a.parse_args()
    print(json.dumps(build(a.out, a.seed, a.fixed), indent=1)[:200], "...")
