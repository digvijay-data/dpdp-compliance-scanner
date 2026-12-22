"""A second, unrelated schema (a coaching institute with a clinic desk) for testing column mapping. The column
classifier was developed against data/generate.py; this file was written afterwards."""

from __future__ import annotations

from data.synth import CITIES, CONDITIONS, Synth
from dpdpscan.models import Table, Unit

from .names_heldout import FRESH_FIRST, FRESH_LAST


def tables(seed: int = 404, n: int = 60) -> tuple[list[Unit], dict[tuple[str, str], str]]:
    s = Synth(seed, FRESH_FIRST, FRESH_LAST)
    r = s.r

    def many(fn):
        return [fn() for _ in range(n)]

    spec: dict[str, dict[str, tuple[str | None, list]]] = {
        "stu_master": {
            "id": (None, list(range(1, n + 1))), "stuNm": ("NAME", many(s.name)), "fatherName": ("NAME", many(s.name)),
            "mob_no": ("PHONE", many(s.phone)), "alt_contact": ("PHONE", many(lambda: "0" + s.phone())), "birth_dt": ("DOB", many(lambda: f"{r.randint(1, 28):02d}-{r.randint(1, 12):02d}-{r.randint(1998, 2006)}")),
            "uidai_no": ("AADHAAR", many(lambda: s.aadhaar(True))), "roll_no": (None, many(lambda: s.digits(12))), "caste_category": ("COMMUNITY", many(lambda: r.choice(["GEN", "OBC", "SC", "ST"]))),
            "res_addr": ("ADDRESS", many(s.address)), "city": (None, many(lambda: r.choice(CITIES)[0])), "course_name": (None, many(lambda: r.choice(["NEET Foundation", "JEE Main", "Class Ten Science"]))),
            "admission_date": (None, many(lambda: f"{r.randint(1, 28):02d}-04-2026"))},
        "fee_txn": {
            "txn_id": (None, many(lambda: s.digits(16))), "rrn": (None, many(lambda: s.digits(12))), "payer_vpa": ("UPI", many(lambda: s.upi(s.name()))),
            "amt": (None, many(lambda: r.randint(500, 90000))), "created_epoch": (None, many(lambda: 1700000000 + r.randint(0, 9**8))), "remarks": (None, many(lambda: r.choice(["first instalment", "late fee waived by office", "paid in full"])))},
        "faculty": {
            "c1": ("NAME", many(s.name)), "c2": ("EMAIL", many(lambda: s.email(s.name()))), "c3": ("PAN", many(s.pan)), "c4": ("AADHAAR", many(s.aadhaar)), "c5": (None, many(lambda: s.digits(12))),
            "acct_num": ("BANK_ACCOUNT", many(s.account)), "ctc": ("SALARY", many(lambda: r.randint(300000, 2400000))), "branch_name": (None, many(lambda: r.choice(["Hazratganj", "Gomti Nagar"])))},
        "clinic_visits": {
            "student_id": (None, many(lambda: r.randint(1, n))), "abha_id": ("ABHA", many(s.abha)), "presenting_symptoms": ("HEALTH", many(lambda: r.choice(CONDITIONS))), "bloodGroup": ("HEALTH", many(lambda: r.choice(["A+", "B-", "O+", "AB+"]))),
            "health_check_status": (None, many(lambda: r.choice(["done", "pending"])))},
        "access_log": {"client_ip": ("IP", many(s.ip)), "lat": ("GEO", many(lambda: f"{r.uniform(20, 30):.5f}")), "lng": ("GEO", many(lambda: f"{r.uniform(72, 85):.5f}")), "user_agent": (None, many(lambda: "Mozilla/5.0 (Linux; Android 15)")),
                       "session_token": (None, many(lambda: s.digits(20)))},
        "assets": {"device_name": (None, many(lambda: r.choice(["Epson Projector", "Dell Monitor", "Canon Printer"]))), "imei": (None, many(lambda: s.digits(15))), "asset_tag": (None, many(lambda: "AST" + s.digits(7))),
                   "supplier_name": (None, many(lambda: r.choice(["Verma Electronics", "Mehta Traders"]))), "gst_no": (None, many(lambda: s.gstin(s.company_pan()))), "warranty_till": (None, many(lambda: "2028-03-31"))},
    }
    units = [Unit(f"inst.{t}", "inst", "database", Table(t, {c: v for c, (_, v) in cols.items()}, "id" if "id" in cols else None)) for t, cols in spec.items()]
    return units, {(f"inst.{t}", c): ty for t, cols in spec.items() for c, (ty, _) in cols.items() if ty}
