"""Decide what a table column holds, from its name and its values together.

The key test for Aadhaar is statistical: if a column of 12-digit numbers is really Aadhaar, almost every value passes the
Verhoeff check digit. For order numbers or timestamps only about 10% do. The same idea separates cards from other
16-digit numbers.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from . import checks
from .catalog import mask
from .detect import detect, parse_date
from .names import span_score

HINTS: list[tuple[str, str]] = [
    ("AADHAAR", r"aadh?aa?r|\buid(ai)?( ?no| ?num\w*)?\b"),
    ("ABHA", r"\babha\b|health id"),
    ("PAN", r"\bpan\b"),
    ("GSTIN", r"\bgstin?\b"),
    ("UAN", r"\buan\b"),
    ("PASSPORT", r"passport"),
    ("VOTER_ID", r"voter|\bepic\b"),
    ("DRIVING_LICENCE", r"driving|licen[cs]e no|\bdl\b"),
    ("CREDENTIAL", r"passw(or)?d|\bpwd\b|\bpin code hash\b|secret|\botp\b|\bmpin\b"),
    ("BIOMETRIC", r"biometric|finger ?print|\biris\b|face (embedding|template|vector)"),
    ("CARD", r"\bcard( ?no| ?num\w*)?\b"),
    ("BANK_ACCOUNT", r"account ?(no|num\w*)|\bacct?\b|bank (account|ac)|\ba c no\b|\bac no\b"),
    ("UPI", r"\bupi\b|\bvpa\b"),
    ("PHONE", r"phone|mobile|\bmob\b|msisdn|whats ?app|contact( ?no| ?num\w*)|\bcell\b"),
    ("EMAIL", r"e ?mail"),
    ("DOB", r"\bdob\b|birth"),
    ("GENDER", r"\bgender\b|\bsex\b"),
    ("COMMUNITY", r"religio|\bcaste\b|community|ethnic"),
    ("HEALTH", r"diagnos|disease|medical|health|prescri|blood|allerg|disab|symptom|condition|medicine|\brx\b"),
    ("SALARY", r"salary|\bctc\b|\bincome\b|\bwages?\b|net pay|gross pay"),
    ("GEO", r"\blat(itude)?\b|\b(lng|lon(g|gitude)?)\b|\bgeo\b|coordinates"),
    ("IP", r"\bip\b|ip ?addr"),
    ("VEHICLE", r"vehicle|registration no"),
    ("ADDRESS", r"\baddr(ess)?\b|street|residence|\baddress line\b|locality|landmark"),
    ("NAME", r"\bname\b|\b\w{2,4} nm\b|\b(first|last|full|middle|sur) ?name\b|nominee|guardian|father|mother|spouse"),
]
_HINTS = [(t, re.compile(p)) for t, p in HINTS]
_NOT_PERSON = re.compile(r"product|company|brand|file|table|item|category|campaign|store|bank|city|state|vendor|supplier|"
                         r"event|host|user agent|branch|country|department|plan|service|org|firm|legal|trade|medicine|sku")
FAST_HASH = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", re.I)
SLOW_HASH = re.compile(r"\$2[aby]\$.{56}|\$argon2.*|pbkdf2.*|scrypt.*", re.I)
CIPHER = re.compile(r"(enc|vault|tok|ref|kms)[:_-][\w+/=:-]{8,}|gAAAA[\w=-]{40,}|(?=[\w+/]*[A-Z])(?=[\w+/]*[a-z])(?=[\w+/]*\d)[A-Za-z0-9+/]{40,}={0,2}", re.I)
MASKED = re.compile(r"(?=.*[xX*•#]{3})[xX*•#\d@.\w +-]{4,}")
FULL: dict[str, re.Pattern] = {
    "PHONE": re.compile(r"(\+?91[ -]?|0)?[6-9]\d(?:[ -]?\d){8}"),
    "EMAIL": re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"),
    "PAN": re.compile(r"[A-Z]{3}P[A-Z]\d{4}[A-Z]", re.I),
    "GSTIN": re.compile(r"\d{2}[A-Z]{3}P[A-Z]\d{4}[A-Z]\wZ\w", re.I),
    "PASSPORT": re.compile(r"[A-PR-WY][1-9]\d ?\d{4}[1-9]"),
    "VOTER_ID": re.compile(r"[A-Z]{3}\d{7}"),
    "UPI": re.compile(r"[\w.-]{2,}@[a-z]{2,}", re.I),
    "ABHA": re.compile(r"\d{2}-?\d{4}-?\d{4}-?\d{4}|[\w.]{4,}@(abdm|sbx)"),
    "BANK_ACCOUNT": re.compile(r"\d{9,18}"),
    "UAN": re.compile(r"\d{12}"),
    "GENDER": re.compile(r"m|f|o|male|female|other|transgender|non-binary", re.I),
    "SALARY": re.compile(r"(₹|rs\.?|inr)? ?[\d,]{3,}(\.\d+)?", re.I),
    "VEHICLE": re.compile(r"[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}"),
}


@dataclass
class ColumnResult:
    type: str
    count: int  # non-empty values that hold this type
    confidence: float
    protection: str  # plain | masked | weakly hashed | hashed | encrypted
    evidence: str
    sample: str
    embedded: bool = False  # found inside free text rather than being the column itself
    invalid: int = 0  # values that fail the structural check
    distinct: set[str] = field(default_factory=set, repr=False)


def tokens(name: str) -> str:
    """customerPhone_no -> 'customer phone no'."""
    s = re.sub(r"([a-z\d])([A-Z])", r"\1 \2", str(name))
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def hint(name: str) -> str | None:
    t = tokens(name)
    for type_id, pat in _HINTS:
        if pat.search(t):
            if type_id == "NAME" and _NOT_PERSON.search(t):
                continue
            if type_id == "ADDRESS" and re.search(r"\bip\b|\bmac\b|e ?mail", t):
                continue
            if type_id == "HEALTH" and re.search(r"check|status$|endpoint", t):
                continue
            return type_id
    return None


def _share(values: list[str], ok) -> float:
    return sum(1 for v in values if ok(v)) / len(values)


def protection(values: list[str]) -> str:
    if _share(values, FAST_HASH.fullmatch) > 0.8:
        return "weakly hashed"  # MD5 or SHA without a slow function: short numbers can be guessed back
    if _share(values, SLOW_HASH.fullmatch) > 0.8:
        return "hashed"
    if _share(values, CIPHER.fullmatch) > 0.8:
        return "encrypted"
    if _share(values, MASKED.fullmatch) > 0.8:
        return "masked"
    return "plain"


def classify(name: str, raw: list, sample_size: int = 400) -> list[ColumnResult]:
    """What a column holds. Usually zero or one result; a free-text column can hold several types."""
    values = [str(v).strip() for v in raw if v is not None and str(v).strip() not in ("", "nan", "None", "NaT", "null")]
    if not values:
        return []
    step = max(1, len(values) // sample_size)
    s = values[::step][:sample_size]
    h, n = hint(name), len(values)

    def result(t, conf, prot, why, invalid=0):
        shown = mask(t, values[0]) if prot == "plain" else values[0] if prot == "masked" else f"[{prot} value]"
        return [ColumnResult(t, n, round(conf, 2), prot, why, shown[:40], invalid=invalid)]

    prot = protection(s)
    if h and prot != "plain":
        return result(h, 0.9, prot, f"column name says {h}; values are {prot}")

    # 12-digit columns: the check digit decides
    twelve = [v for v in s if re.fullmatch(r"\d{4}[ -]?\d{4}[ -]?\d{4}", v)]
    if len(twelve) > 0.8 * len(s) and h not in ("UAN", "BANK_ACCOUNT", "PHONE"):
        ok = _share(twelve, checks.aadhaar_ok)
        if ok > 0.6 and (len(s) >= 8 or h == "AADHAAR") or h == "AADHAAR":
            bad = sum(1 for v in values if not checks.aadhaar_ok(v))
            return result("AADHAAR", 0.99 if ok > 0.6 else 0.75, "plain", f"{ok:.0%} of values pass the Aadhaar check digit "
                          "(random numbers: about 10%)", bad)
        if ok <= 0.6 and h is None:
            return []
    if _share(s, lambda v: bool(re.fullmatch(r"\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}", v))) > 0.8:
        ok = _share(s, checks.card_ok)
        if ok > 0.8 or h == "CARD":
            return result("CARD", 0.97, "plain", f"{ok:.0%} of values pass the card check digit and network prefix",
                          sum(1 for v in values if not checks.card_ok(v)))
        vid = _share(s, checks.vid_ok)
        return result("VID", 0.9, "plain", f"{vid:.0%} of values pass the VID check digit") if vid > 0.8 else []

    if h == "DOB":
        ok = _share(s, lambda v: parse_date(v) is not None)
        return result("DOB", 0.97, "plain", "column name and date values agree") if ok > 0.6 else []
    if h == "CREDENTIAL":
        return result(h, 0.9, "plain", "column name says secret, and the values are not hashed")
    if h == "NAME":
        score = sum(map(span_score, s)) / len(s)
        return result(h, min(0.99, 0.5 + score / 2), "plain", f"column name and values agree (name model {score:.2f})") if score > 0.5 else []
    if h == "GEO":
        num = _share(s, lambda v: bool(re.fullmatch(r"-?\d{1,3}\.\d{3,}(,\s*-?\d{1,3}\.\d{3,})?", v)))
        return result(h, 0.95, "plain", "coordinate column with precise decimals") if num > 0.7 else []
    if h == "IP":
        ok = _share(s, lambda v: bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{6,}", v, re.I)))
        return result(h, 0.95, "plain", "IP address column") if ok > 0.7 else []
    if h in ("COMMUNITY", "BIOMETRIC"):
        return result(h, 0.85, "plain", "column name")
    if h == "HEALTH" and sum(map(len, s)) / len(s) < 40:
        words = _share(s, lambda v: bool(re.search(r"[A-Za-z]{2,}|[ABO]{1,2}[+-]", v)) and v.lower() not in ("true", "false", "yes", "no"))
        return result(h, 0.85, "plain", "health column with descriptive values") if words > 0.6 else []
    if h == "ADDRESS":
        ok = _share(s, lambda v: len(v) > 8 and " " in v)
        return result(h, 0.92, "plain", "address column") if ok > 0.6 else []
    if h in ("PAN", "GSTIN"):
        # firms' and companies' PANs are not personal data; the fourth letter tells them apart
        shape = _share(s, lambda v: checks.pan_ok(v if h == "PAN" else v[2:12]))
        mine = [v for v in values if FULL[h].fullmatch(v)]
        if shape < 0.6 or not mine:
            return []
        bad = sum(1 for v in mine if h == "GSTIN" and not checks.gstin_ok(v))
        what = "individuals" if h == "PAN" else "sole proprietors"
        return [ColumnResult(h, len(mine), 0.97, "plain", f"column name agrees; {len(mine)} of {n} values belong to {what}", mask(h, mine[0]), invalid=bad)]
    if h in FULL:
        ok = _share(s, FULL[h].fullmatch)
        if ok > 0.6:
            return result(h, 0.97, "plain", f"column name and {ok:.0%} of values agree",
                          sum(1 for v in values if not checks.mobile_ok(v)) if h == "PHONE" else 0)
        if h not in ("EMAIL", "UPI", "PHONE"):
            return []

    # the name says nothing: let the values speak
    for t in ("EMAIL", "PAN", "GSTIN"):
        ok = _share(s, lambda v, t=t: bool(FULL[t].fullmatch(v)) and (t != "GSTIN" or checks.gstin_ok(v)))
        varied = len({v[:3] if t == "PAN" else v for v in s}) > len(set(s)) / 2  # product codes share a prefix
        if ok > 0.7 and len(s) >= 3 and varied:
            return result(t, 0.9, "plain", f"{ok:.0%} of values look like {t}, although the column name does not say so")
    phones = _share(s, checks.mobile_ok)
    spread = Counter(checks.digits(v)[-10:-8] for v in s)
    if phones > 0.95 and len(s) >= 8 and len(spread) >= 5 and h is None and not re.search(r"id$|time|\bts\b|epoch|no$|amount", tokens(name)):
        return result("PHONE", 0.8, "plain", "all values are valid Indian mobile numbers with varied prefixes")
    wordy = _share(s, lambda v: bool(re.fullmatch(r"[A-Z][a-z]+(?: [A-Z][a-z]*\.?){1,3}", v)))
    if wordy > 0.8 and len(s) >= 5 and not _NOT_PERSON.search(tokens(name)):
        score = sum(map(span_score, s)) / len(s)
        if score > 0.6:
            return result("NAME", round(score * 0.9, 2), "plain", f"values look like Indian full names (name model {score:.2f})")
    return _free_text(name, values)


def _free_text(name: str, values: list[str]) -> list[ColumnResult]:
    if sum(1 for v in values if re.search(r"[A-Za-z\u0900-\u0dff]{2}", v) and len(v) > 14) < 0.05 * len(values):
        return []
    counts: Counter = Counter()
    best: dict[str, tuple] = {}
    masked: Counter = Counter()
    for v in values:
        for t, m in {m.type: m for m in detect(v)}.items():
            if m.masked:
                masked[t] += 1
                continue
            counts[t] += 1
            if t not in best or m.confidence > best[t][0]:
                best[t] = (m.confidence, m.reason, mask(t, m.value))
    return [ColumnResult(t, c, best[t][0], "plain", f"inside free text in {c} of {len(values)} rows: {best[t][1]}", best[t][2],
                         embedded=True) for t, c in counts.most_common()]
