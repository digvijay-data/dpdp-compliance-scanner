"""Checksum and structure validators for Indian identifiers. No I/O, no third-party imports."""

from __future__ import annotations

import re

_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]

# GSTIN state and territory codes currently or formerly in use
GST_STATES = {f"{i:02d}" for i in range(1, 39)} | {"97", "99"}
RTO_STATES = set("AN AP AR AS BR CG CH DD DL DN GA GJ HP HR JH JK KA KL LA LD MH ML MN MP MZ NL OD OR PB PY RJ "
                 "SK TN TR TS TG UK UA UP WB".split())
PAN_HOLDER = {"P": "individual", "C": "company", "H": "HUF", "F": "firm / LLP", "A": "association of persons",
              "T": "trust", "B": "body of individuals", "L": "local authority", "J": "artificial juridical person",
              "G": "government"}


def digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_digit(body: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(body)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


def aadhaar_ok(s: str) -> bool:
    """12 digits, never starts with 0 or 1, Verhoeff check digit, not one repeated digit."""
    d = digits(s)
    return len(d) == 12 and d[0] not in "01" and len(set(d)) > 1 and verhoeff_ok(d)


def vid_ok(s: str) -> bool:
    d = digits(s)
    return len(d) == 16 and d[0] not in "01" and len(set(d)) > 1 and verhoeff_ok(d)


def luhn_ok(s: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits(s))):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def luhn_digit(body: str) -> str:
    return next(str(d) for d in range(10) if luhn_ok(body + str(d)))


def card_ok(s: str) -> bool:
    """Luhn plus a real card-network prefix and length."""
    d = digits(s)
    if len(set(d)) < 2 or not luhn_ok(d):
        return False
    two, four = int(d[:2]), int(d[:4])
    if len(d) == 16:
        return d[0] == "4" or 51 <= two <= 55 or 2221 <= four <= 2720 or two in (60, 65, 81, 82) or d[:3] == "508"
    return len(d) == 15 and two in (34, 37)


def pan_ok(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]", s.upper()))


def pan_holder(s: str) -> str:
    return PAN_HOLDER.get(s[3].upper(), "unknown")


def gstin_check(first14: str) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total = 0
    for i, ch in enumerate(first14):
        p = chars.index(ch) * (2 if i % 2 else 1)
        total += p // 36 + p % 36
    return chars[(36 - total % 36) % 36]


def gstin_ok(s: str) -> bool:
    s = s.upper()
    return (bool(re.fullmatch(r"\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z]", s)) and s[:2] in GST_STATES
            and pan_ok(s[2:12]) and gstin_check(s[:14]) == s[14])


def mobile_ok(s: str) -> bool:
    """Indian mobile: 10 digits starting 6-9, optional 0 / 91 prefix, not an obvious filler."""
    d = digits(s)
    if len(d) == 12 and d.startswith("91"):
        d = d[2:]
    elif len(d) == 11 and d.startswith("0"):
        d = d[1:]
    return len(d) == 10 and d[0] in "6789" and len(set(d)) > 2


def dl_ok(s: str) -> bool:
    c = re.sub(r"[\s-]", "", s.upper())
    return bool(re.fullmatch(r"[A-Z]{2}\d{2}(19|20)\d{2}\d{7}", c)) and c[:2] in RTO_STATES
