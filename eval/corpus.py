"""Labelled text for measuring detection. `dev` templates were used while writing the rules. `heldout` templates, with
held-out names, were written afterwards in other styles; eval/first_run.json is their score before anything was changed
because of them. `fresh` templates came last and measure the final version.

{TYPE:value} marks a labelled span. Everything unmarked is not personal data, including the look-alikes.
"""

from __future__ import annotations

import re

from data.names_train import FIRST, LAST
from data.synth import Synth

from . import names_heldout


def _dev(s: Synth) -> list[str]:
    n, n2 = s.name(), s.name()
    return [
        f"Aadhaar No: {{AADHAAR:{s.aadhaar(True)}}}\nName: {{NAME:{n}}}\nMobile: {{PHONE:+91 {s.phone()}}}",
        f"Order {'2026' + s.digits(8)} was shipped with AWB {s.digits(12)}. Call support on 1800 200 0000.",
        f"Dear {{NAME:{n}}}, your PAN {{PAN:{s.pan()}}} is verified. Write to {{EMAIL:{s.email(n)}}}.",
        f"Transfer to a/c {{BANK_ACCOUNT:{s.account()}}} IFSC {s.ifsc()} in the name of {{NAME:{n2}}}",
        f"Vendor PAN {s.company_pan()}, GSTIN {s.gstin(s.company_pan())}, invoice {s.digits(10)}",
        f"Ship to {{ADDRESS:{s.address()}}}. Contact {{PHONE:{s.phone()}}}",
        f"Card {{CARD:{s.card()}}} was declined, UTR {s.digits(12)}",
        f"Patient {{NAME:{n}}}, DOB {{DOB:{s.r.randint(1, 28):02d}/{s.r.randint(1, 12):02d}/{s.r.randint(1950, 2005)}}}, has {{HEALTH:diabetes}}.",
        f"UPI {{UPI:{s.upi(n)}}} for refund of Rs {s.r.randint(100, 9999)}",
        "Diabetes awareness camp on 14/11/2026 at Civil Hospital, Lucknow.",
        f"DEBUG request_id={s.digits(12)} ts={1700000000 + s.r.randint(0, 9999999)} ip={{IP:{s.ip()}}}",
        f"SKU ABCPK{s.digits(4)}Z batch {s.digits(10)} barcode 890{s.digits(10)}",
    ]


_HI = str.maketrans("0123456789", "०१२३४५६७८९")


def _heldout(s: Synth) -> list[str]:
    n, n2, n3 = s.name(), s.name(), s.name()
    ph = s.phone()
    return [
        f"bhaiya mera number {{PHONE:{ph}}} hai, delivery {{NAME:{n}}} ke naam se karna",
        f"आधार नंबर {{AADHAAR:{s.aadhaar(True).translate(_HI)}}} और मोबाइल {{PHONE:{s.phone().translate(_HI)}}}",
        f"DISCHARGE SUMMARY\nPatient Name : {{NAME:{n}}}\nABHA : {{ABHA:{s.abha()}}}\nDiagnosis : {{HEALTH:Hypertension}}\nConsultant: Dr. {{NAME:{n2}}}",
        f"Nominee details: {{NAME:{n2}}} (spouse), born on {{DOB:{s.r.randint(1, 28)} March {s.r.randint(1960, 1999)}}}, passport {{PASSPORT:{s.passport()}}}",
        f"Hi team, {{NAME:{n}}} joined today. UAN {{UAN:10{s.digits(10)}}}, salary account {{BANK_ACCOUNT:{s.account()}}}.",
        f"Voter ID {{VOTER_ID:{s.voter()}}} and DL {{DRIVING_LICENCE:{s.licence()}}} collected from the driver.",
        f"{{\"user\": \"{{EMAIL:{s.email(n)}}}\", \"phone\": \"{{PHONE:{s.phone()}}}\", \"orderId\": \"{s.digits(12)}\", \"amount\": {s.digits(5)}}}",
        f"Meter reading for consumer no {s.digits(10)} is {s.digits(6)} units. Bill no {s.digits(12)}.",
        f"Tracking {s.digits(12)} handed to Blue Dart at Andheri East hub, Mumbai 400069.",
        f"EWAY BILL {s.digits(12)} dated 03/12/2026, vehicle {{VEHICLE:UP32 {s.r.choice(['AB', 'KT', 'MN'])} {s.digits(4)}}}",
        f"Payment ref {s.digits(16)} received. RRN {s.digits(12)}. Thank you for shopping at Kaveri Stores.",
        f"Guest {{NAME:{n3}}} checked in, ID proof Aadhaar {{AADHAAR:{s.aadhaar()}}}, mob: {{PHONE:{ph[:5]} {ph[5:]}}}",
        f"Pls call {{NAME:{n}}} on {{PHONE:{ph[:3]}-{ph[3:6]}-{ph[6:]}}} regarding the loan",
        "The quarterly sales meeting for Uttar Pradesh is on 12 January 2027. Agenda: Ashoka Hall booking, Tata Motors visit.",
        f"Resident of {{ADDRESS:H.No {s.r.randint(1, 400)}, Aminabad, Lucknow 226018}}, S/o {{NAME:{n2}}}",
        f"IMEI {s.digits(15)}, serial {s.digits(12)}, warranty valid till 30/09/2028",
        f"GST portal: proprietor GSTIN {{GSTIN:{s.gstin(s.pan())}}}; distributor GSTIN {s.gstin(s.company_pan())}",
        "Asthma inhaler stock is low. Reorder 40 units of Salbutamol before Friday.",
    ]


def _fresh(s: Synth) -> list[str]:
    """Written after every fix that the held-out errors led to, with a third set of names. Scored once, never tuned on."""
    n, n2 = s.name(), s.name()
    return [
        f"Rent agreement between {{NAME:{n}}} (landlord) and {{NAME:{n2}}} (tenant) for the flat at Hazratganj.",
        f"Complaint No. {s.digits(10)}: caller {{NAME:{n}}} says OTP went to old mobile {{PHONE:{s.phone()}}}",
        f"KYC done. UID {{AADHAAR:{s.aadhaar(True).replace(' ', '-')}}}, PAN-{{PAN:{s.pan()}}}.",
        f"Student: {{NAME:{n}}} | Class 9B | D.O.B {{DOB:{s.r.randint(1, 28):02d}-{s.r.randint(1, 12):02d}-{s.r.randint(2010, 2013)}}} | Parent mob {{PHONE:0{s.phone()}}}",
        f"Please credit my refund to {{UPI:{s.upi(n)}}} or account number {{BANK_ACCOUNT:{s.account()}}}. {{NAME:{n}}}",
        f"Consignment {s.digits(12)} from Bhiwandi reached Nagpur depot at 14:20. Lorry receipt {s.digits(9)}.",
        f"Policy no {s.digits(12)}, premium Rs 12,400 due 01/02/2027. Toll free 1800 266 0101.",
        f"मरीज का नाम {{NAME:{n}}}, फोन {{PHONE:{s.phone()}}}, पता: {{ADDRESS:12, Civil Lines, Prayagraj 211001}}",
        f"E-challan {s.digits(14)} for {{VEHICLE:DL8C{s.r.choice(['AF', 'BQ', 'CN'])}{s.digits(4)}}}, licence {{DRIVING_LICENCE:{s.licence().replace(' ', '-')}}}",
        f"Lab report for {{NAME:{n2}}}: {{HEALTH:HbA1c}} 7.9, treated for {{HEALTH:thyroid}} since 2019. Email {{EMAIL:{s.email(n2)}}}",
        f"Tender opened at Rail Bhavan. Bidders: Larsen Projects, Godrej Interio. EMD receipt {s.digits(16)}.",
        f"wa.me chat: \"{{NAME:{n}}} here, my no is {{PHONE:+91-{s.phone()}}}, order #{s.digits(9)} not received\"",
        "New store opens at Phoenix Palladium, Lower Parel on Republic Day. Sharma Sweets and Verma Electronics are partners.",
        f"HSN 21069099 qty 400 lot {s.digits(10)} FSSAI {s.digits(14)}",
    ]


_TAG = re.compile(r"\{([A-Z_]+):(.*?)\}", re.S)


def parse(marked: str) -> tuple[str, list[tuple[str, int, int]]]:
    out, spans, pos = "", [], 0
    for m in _TAG.finditer(marked):
        out += marked[pos:m.start()]
        spans.append((m[1], len(out), len(out) + len(m[2])))
        out += m[2]
        pos = m.end()
    return out + marked[pos:], spans


def documents(split: str, seed: int, rounds: int = 25) -> list[tuple[str, list[tuple[str, int, int]]]]:
    first, last, make = {"dev": (FIRST, LAST, _dev), "heldout": (names_heldout.FIRST, names_heldout.LAST, _heldout),
                         "fresh": (names_heldout.FRESH_FIRST, names_heldout.FRESH_LAST, _fresh)}[split]
    s = Synth(seed, first, last)
    return [parse(t) for _ in range(rounds) for t in make(s)]
