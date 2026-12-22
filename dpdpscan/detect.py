"""Find personal data in free text.

Each detector pairs a pattern with a structural check (checksum, prefix, state code) and the words around the match.
A 12-digit number passes the Aadhaar check digit one time in ten by chance, so shape alone is never enough.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date

from . import checks
from .names import find_names

THRESHOLD = 0.5


@dataclass(slots=True)
class Match:
    type: str
    start: int
    end: int
    value: str  # raw, in memory only; reports use catalog.mask()
    confidence: float
    reason: str
    valid: bool = True
    masked: bool = False


# Indic digits map one to one onto ASCII, so offsets into the original text stay correct
_DIGITS = {ord(base) + i: str(i) for base in "०০૦੦୦௦౦೦൦" for i in range(10)}

HEALTH_TERMS = (
    "diabet", "hypertens", "asthma", "cancer", "tumou?r", "hiv", "tubercul", "pregnan", "depressi", "anxiety", "epilep",
    "arthrit", "thyroid", "hepatit", "dialysis", "chemotherap", "insulin", "metformin", "amlodipine", "levothyroxine",
    "diagnosed", "prescription", "blood group", "blood pressure", "haemoglobin", "hba1c", "allerg", "disab", "psychiatr",
    "miscarriage", "surgery", "migraine", "cardiac",
)
_HEALTH = re.compile(rf"\b(?:{'|'.join(HEALTH_TERMS)})\w*|मधुमेह|रक्तचाप", re.I)

_UPI = ("okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|ptyes|ptaxis|pthdfc|ptsbi|upi|apl|yapl|rapl|axisbank|hdfcbank|"
        "icici|sbi|kotak|barodampay|idfcbank|federal|indus|jupiteraxis|fam|airtel|freecharge|waaxis|wahdfcbank|waicici|"
        "wasbi|superyes|slice|naviaxis")
_ROLE = re.compile(r"^(?:info|support|sales|admin|contact|help|helpdesk|care|customercare|billing|accounts?|hr|careers|jobs|"
                   r"noreply|no-reply|donotreply|team|office|enquiry|service|marketing|press|legal|privacy|dpo|grievance|"
                   r"orders?|security|webmaster|postmaster|alerts?|notifications?|updates|newsletter|feedback)"
                   r"(?:[._+-].*)?@", re.I)

_NEG = re.compile(r"(?<![A-Za-z])(?:orders?|invoices?|inv|txn|transactions?|utr|rrn|ref(?:erence)?|awb|tracking|shipment|consignment|sku|"
                  r"batch|lot|serial|barcode|ean|gtin|ticket|docket|complaint|case|application|po|hsn|sac|part|model|item|product|product code|"
                  r"request|req|trace|event|epoch|timestamp|ts|challan|receipt|voucher|cin|build|version|imei|meter|consumer|connection|policy|qty|"
                  r"payment id|session|job)(?![A-Za-z])[\w\s.:#=\"'/-]{0,14}$", re.I)

# PANs and licences are distinctive: only a product-code label makes them doubtful
_NEG_CODE = re.compile(r"(?<![A-Za-z])(?:sku|batch|lot|serial|part|model|item code|product code|coupon|promo)(?![A-Za-z])[\w\s.:#=\"'/-]{0,10}$", re.I)

CTX = {
    "AADHAAR": re.compile(r"aadh?aa?r|\buid\b|uidai|आधार|ஆதார்|আধার|e-?kyc", re.I),
    "VID": re.compile(r"\bvid\b|virtual id", re.I),
    "UAN": re.compile(r"\buan\b|universal account|\bepfo?\b|provident", re.I),
    "PAN": re.compile(r"\bpan\b|permanent account|income tax|पैन", re.I),
    "PHONE": re.compile(r"phone|mobile|\bmob\b|\bcell\b|\btel\b|contact|call|whats ?app|\bsms\b|\bph\b|msisdn|मोबाइल|फ़?ोन", re.I),
    "BANK_ACCOUNT": re.compile(r"\ba/?c\b|account|\bacct\b|खाता|beneficiary", re.I),
    "PASSPORT": re.compile(r"passport|पासपोर्ट", re.I),
    "VOTER_ID": re.compile(r"voter|\bepic\b|election|मतदाता", re.I),
    "DRIVING_LICENCE": re.compile(r"driv|licen[cs]e|\bdl\b", re.I),
    "ABHA": re.compile(r"abha|health id|abdm|ayushman", re.I),
    "DOB": re.compile(r"\bd\.?o\.?b\b|birth|born|जन्म", re.I),
    "CARD": re.compile(r"card|visa|master|rupay|debit|credit", re.I),
    "VEHICLE": re.compile(r"vehicle|\bcar\b|bike|\breg(?:n|istration)?\b|number plate|parking|\brc\b", re.I),
    "IP": re.compile(r"\bip\b|client|remote|addr|login|session", re.I),
}
_DATE = re.compile(r"\b(\d{1,2})[/.\- ](\d{1,2}|[A-Za-z]{3,9})[/.\- ,]{1,2}((?:19|20)\d{2})\b|\b((?:19|20)\d{2})-(\d{2})-(\d{2})\b")
_MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}


def parse_date(s: str) -> date | None:
    """Day-first dates, as written in India, or ISO."""
    m = _DATE.search(str(s))
    if not m:
        return None
    try:
        if m.group(4):
            return date(int(m.group(4)), int(m.group(5)), int(m.group(6)))
        mon = m.group(2)
        month = int(mon) if mon.isdigit() else _MONTHS.get(mon[:3].lower(), 0)
        return date(int(m.group(3)), month, int(m.group(1)))
    except ValueError:
        return None


def _public_ip(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).is_global
    except ValueError:
        return False


def _in_india(m: re.Match) -> bool:
    return 6 <= float(m.group(1)) <= 37.6 and 68 <= float(m.group(2)) <= 97.6


@dataclass(frozen=True)
class Rule:
    type: str
    pattern: re.Pattern
    check: Callable[[re.Match], bool]
    base: float  # confidence when the structural check passes and there is no context
    boost: float = 0.3  # added when a context word is near
    invalid_with_ctx: float = 0.0  # confidence when the check fails but the text says what it is
    neg: bool = True  # lowered when the number is introduced as an order, invoice, UTR...
    group: int = 0


R = re.compile
RULES = [
    Rule("AADHAAR", R(r"(?<![\w/-])\d{4}[ -]\d{4}[ -]\d{4}(?![\w-]|[ -]\d)"), lambda m: checks.aadhaar_ok(m[0]), 0.75, 0.24, 0.6),
    Rule("AADHAAR", R(r"(?<![\w/.+-])\d{12}(?![\w-]|\.\d)"), lambda m: checks.aadhaar_ok(m[0]), 0.3, 0.6, 0.55),
    Rule("UAN", R(r"(?<![\w/-])\d{12}(?![\w-])"), lambda m: True, 0.0, 0.85),
    Rule("VID", R(r"(?<![\w/-])\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])"), lambda m: checks.vid_ok(m[0]), 0.1, 0.8),
    Rule("CARD", R(r"(?<![\w/-])\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])|(?<![\w/-])3[47]\d{2}[ -]?\d{6}[ -]?\d{5}(?![\w-])"),
         lambda m: checks.card_ok(m[0]), 0.7, 0.28),
    Rule("PAN", R(r"(?<![A-Za-z0-9])(?<![A-Z0-9]{2}-)[A-Z]{3}P[A-Z]\d{4}[A-Z](?![A-Za-z0-9-])|(?<=PAN-)[A-Z]{3}P[A-Z]\d{4}[A-Z]\b"), lambda m: True, 0.8, 0.18),
    Rule("PAN", R(r"(?<![A-Za-z0-9-])[a-z]{3}p[a-z]\d{4}[a-z](?![A-Za-z0-9-])"), lambda m: True, 0.45, 0.4),
    Rule("GSTIN", R(r"(?<!\w)\d{2}[A-Z]{3}P[A-Z]\d{4}[A-Z][0-9A-Z]Z[0-9A-Z](?!\w)"), lambda m: checks.gstin_ok(m[0]), 0.95, 0, 0, False),
    Rule("PHONE", R(r"(?<![\w.])(?:\+91[ -]?|0091[ -]?)[6-9]\d(?:[ -]?\d){8}(?!\w)"), lambda m: checks.mobile_ok(m[0]), 0.92, 0.07, neg=False),
    Rule("PHONE", R(r"(?<![\w./+-])0?(?:[6-9]\d{4}[ -]\d{5}|[6-9]\d{2}[ -]\d{3}[ -]\d{4}|[6-9]\d{3}[ -]\d{3}[ -]\d{3})(?![\w-])"), lambda m: checks.mobile_ok(m[0]), 0.7, 0.28),
    Rule("PHONE", R(r"(?<![\w./+-])(?:91|0)?[6-9]\d{9}(?![\w-]|\.\d)"), lambda m: checks.mobile_ok(m[0]), 0.55, 0.4),
    Rule("EMAIL", R(r"(?<![\w.+-])[A-Za-z0-9][\w.+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
         lambda m: not _ROLE.match(m[0]), 0.95, 0, neg=False),
    Rule("UPI", R(rf"(?<![\w.+-])[\w.-]{{2,}}@(?:{_UPI})\b(?!\.\w)", re.I), lambda m: not _ROLE.match(m[0]), 0.9, 0, neg=False),
    Rule("ABHA", R(r"(?<![\w-])\d{2}-\d{4}-\d{4}-\d{4}(?![\w-])"), lambda m: True, 0.75, 0.24, neg=False),
    Rule("ABHA", R(r"(?<!\w)(?:\d{14}|[\w.]{4,}@(?:abdm|sbx))(?!\w)"), lambda m: True, 0.15, 0.75),
    Rule("PASSPORT", R(r"(?<!\w)[A-PR-WY][1-9]\d ?\d{4}[1-9](?!\w)"), lambda m: True, 0.2, 0.7),
    Rule("VOTER_ID", R(r"(?<!\w)[A-Z]{3}\d{7}(?!\w)"), lambda m: True, 0.25, 0.65),
    Rule("DRIVING_LICENCE", R(r"(?<!\w)[A-Z]{2}[ -]?\d{2}[ -]?(?:19|20)\d{2}[ -]?\d{7}(?!\w)"), lambda m: checks.dl_ok(m[0]), 0.75, 0.24, neg=False),
    Rule("BANK_ACCOUNT", R(r"(?<![\w/.+-])\d{9,18}(?![\w-]|\.\d)"), lambda m: True, 0.0, 0.8),
    Rule("VEHICLE", R(r"(?<!\w)[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}(?!\w)"), lambda m: m[0][:2] in checks.RTO_STATES, 0.55, 0.4),
    Rule("IP", R(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]\d|\w)"), lambda m: _public_ip(m[0]), 0.5, 0.4),
    Rule("GEO", R(r"(?<![\d.])(\d{1,2}\.\d{4,})\s*,\s*(\d{2}\.\d{4,})(?![\d.])"), _in_india, 0.75, 0, neg=False),
    Rule("DOB", _DATE, lambda m: (d := parse_date(m[0])) is not None and 1910 <= d.year <= date.today().year, 0.0, 0.9, neg=False),
    Rule("ADDRESS", R(r"(?:address|addr|पता|deliver(?:y|ed)? to|ship(?:ped)? to|residing at|resident of|r/o)\s*[:\-]?\s*"
                      r"(.{12,140}?\b[1-8]\d{2} ?\d{3})\b", re.I), lambda m: True, 0.88, 0, neg=False, group=1),
    Rule("ADDRESS", R(r"((?:\b(?:Flat|House|H\.? ?No|Plot|Door No|Shop|Villa|Qtr|Room)\b|#\d).{8,120}?\b[1-8]\d{2} ?\d{3})\b"),
         lambda m: True, 0.85, 0, neg=False, group=1),
]
MASKED = [
    ("AADHAAR", R(r"(?<!\w)[xX*•#]{4}[ -]?[xX*•#]{4}[ -]?\d{4}(?!\w)")),
    ("CARD", R(r"(?<!\w)(?:[xX*•#]{4}[ -]?){3}\d{4}(?!\w)")),
    ("PHONE", R(r"(?<!\w)(?:\+91[ -]?)?[xX*•#]{5,7}\d{3,5}(?!\w)")),
    ("PAN", R(r"(?<!\w)[xX*•#]{5}\d{4}[A-Z](?!\w)|(?<!\w)[xX*•#]{8}\d[A-Z](?!\w)")),
]
_IFSC = R(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")


def _ctx_near(type_id: str, text: str, s: int, e: int) -> bool:
    pat = CTX.get(type_id)
    if not pat:
        return False
    # the label usually comes before the value; look on the same line, or just above for forms
    if pat.search(text[max(0, s - 45):s]):
        return True
    after = text[e:e + 22].split("\n")[0]
    return bool(pat.search(after)) and not re.search(r"\d", after.split(" ")[0])


def detect(text: str, *, names: bool = True, threshold: float = THRESHOLD) -> list[Match]:
    """All personal data in `text`, overlaps resolved, in reading order."""
    if not text:
        return []
    norm = text.translate(_DIGITS)
    found: list[Match] = []
    for t, pat in MASKED:
        found += [Match(t, m.start(), m.end(), text[m.start():m.end()], 0.95, "already masked", masked=True)
                  for m in pat.finditer(norm)]
    for r in RULES:
        for m in r.pattern.finditer(norm):
            s, e = m.span(r.group)
            neg = (_NEG_CODE if r.type == "PAN" else _NEG).search(norm[max(0, s - 32):s]) if r.neg else None
            if neg:  # "SKU 1234": the nearest label wins over an earlier "PAN"
                ctx = r.type in CTX and bool(CTX[r.type].search(neg[0]))
                neg = None if ctx else neg
            else:
                ctx = _ctx_near(r.type, norm, s, e)
            ok = r.check(m)
            if ok:
                conf = r.base + (r.boost if ctx else 0)
                why = "structure check passes" + (", label nearby" if ctx else "")
            elif ctx and r.invalid_with_ctx:
                conf, why = r.invalid_with_ctx, "labelled, but the check digit is wrong"
            else:
                continue
            if r.type == "BANK_ACCOUNT" and not ctx and _IFSC.search(norm[max(0, s - 60):e + 60]):
                conf, why = 0.7, "IFSC code nearby"
            if neg:
                conf -= 0.45
            if conf >= threshold:
                found.append(Match(r.type, s, e, norm[s:e], round(min(conf, 0.99), 2), why, valid=ok))
    if names:
        found += [Match("NAME", s, e, text[s:e], c, why) for s, e, c, why in find_names(text) if c >= threshold]
    found = _resolve(found)
    # a health word is personal data only when it is about somebody
    anchors = [f.start for f in found if f.type not in ("IP", "GEO", "VEHICLE")]
    for m in _HEALTH.finditer(text):
        if any(abs(a - m.start()) < 220 for a in anchors):
            found.append(Match("HEALTH", m.start(), m.end(), m[0], 0.7, "health term next to an identified person"))
    return sorted(found, key=lambda f: f.start)


def _resolve(found: list[Match]) -> list[Match]:
    """Keep the most confident match where several overlap. Addresses may contain other findings."""
    keep: list[Match] = []
    for f in sorted(found, key=lambda f: (-f.confidence, -(f.end - f.start))):
        if all(f.end <= k.start or f.start >= k.end or (f.type == "ADDRESS") != (k.type == "ADDRESS")
               and "NAME" not in (f.type, k.type) for k in keep):
            keep.append(f)
    return keep


def redact(text: str, matches: list[Match] | None = None, style: str = "mask") -> str:
    """Replace every finding. style: "mask" keeps the last digits, "tag" writes [AADHAAR NUMBER]."""
    from .catalog import label, mask

    out, pos = [], 0
    for f in sorted(matches if matches is not None else detect(text), key=lambda f: (f.start, -f.end)):
        if f.start < pos or f.masked:
            continue
        out += [text[pos:f.start], f"[{label(f.type).upper()}]" if style == "tag" else mask(f.type, f.value)]
        pos = f.end
    return "".join(out) + text[pos:]
