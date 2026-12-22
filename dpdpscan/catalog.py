"""Catalogue of the personal-data types the scanner knows, how risky each is, and how to mask it.

`risk` is this tool's own triage level. The DPDP Act has no "sensitive personal data" category: every type here is
personal data under s.2(t) once it relates to an identifiable person, and the duties are the same for all of them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class DataType:
    id: str
    label: str
    group: str
    risk: str  # critical | high | medium | low
    notice_text: str  # wording used in the generated itemised notice


_T = [
    ("AADHAAR", "Aadhaar number", "Government ID", "critical", "your Aadhaar number"),
    ("VID", "Aadhaar Virtual ID", "Government ID", "high", "your Aadhaar Virtual ID"),
    ("PAN", "PAN (individual)", "Government ID", "high", "your PAN"),
    ("PASSPORT", "Passport number", "Government ID", "high", "your passport number"),
    ("VOTER_ID", "Voter ID (EPIC)", "Government ID", "high", "your voter ID number"),
    ("DRIVING_LICENCE", "Driving licence", "Government ID", "high", "your driving licence number"),
    ("UAN", "Provident fund UAN", "Government ID", "medium", "your provident fund UAN"),
    ("GSTIN", "GSTIN of a sole proprietor", "Government ID", "medium", "your GSTIN (sole proprietors)"),
    ("ABHA", "ABHA health ID", "Health", "critical", "your ABHA health ID"),
    ("HEALTH", "Health information", "Health", "critical", "information about your health"),
    ("CARD", "Payment card number", "Financial", "critical", "your payment card number"),
    ("BANK_ACCOUNT", "Bank account number", "Financial", "high", "your bank account number"),
    ("UPI", "UPI ID", "Financial", "medium", "your UPI ID"),
    ("SALARY", "Salary or income", "Financial", "medium", "your salary or income"),
    ("CREDENTIAL", "Password or secret", "Credentials", "critical", "your account password"),
    ("BIOMETRIC", "Biometric data", "Identity", "critical", "your biometric data"),
    ("NAME", "Person name", "Identity", "medium", "your name"),
    ("DOB", "Date of birth", "Identity", "medium", "your date of birth"),
    ("GENDER", "Gender", "Identity", "low", "your gender"),
    ("COMMUNITY", "Religion, caste or community", "Identity", "high", "your religion, caste or community"),
    ("PHONE", "Mobile number", "Contact", "medium", "your mobile number"),
    ("EMAIL", "Email address", "Contact", "medium", "your email address"),
    ("ADDRESS", "Postal address", "Contact", "medium", "your postal address"),
    ("VEHICLE", "Vehicle registration", "Device and location", "low", "your vehicle registration number"),
    ("IP", "IP address", "Device and location", "low", "your IP address"),
    ("GEO", "Precise location", "Device and location", "medium", "your precise location"),
]
TYPES: dict[str, DataType] = {t[0]: DataType(*t) for t in _T}
RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# Identifiers that single out one person, used to link records across systems
LINK_TYPES = {"AADHAAR", "PAN", "PHONE", "EMAIL", "ABHA", "PASSPORT", "UPI"}
# Types that must not sit unprotected in a database or file
PROTECT_TYPES = {t.id for t in TYPES.values() if t.risk in ("critical", "high")} - {"COMMUNITY"}


def label(type_id: str) -> str:
    return TYPES[type_id].label


def _keep_last(value: str, n: int) -> str:
    """Mask every letter and digit except the last n, keeping separators so the shape stays readable."""
    total = sum(c.isalnum() for c in value)
    out, seen = [], 0
    for c in value:
        if c.isalnum():
            seen += 1
            out.append(c if seen > total - n else "X")
        else:
            out.append(c)
    return "".join(out)


def mask(type_id: str, value: str) -> str:
    """One-way display mask. Used in every report, so raw values never leave the scanner's memory."""
    v = str(value).strip()
    if type_id in ("AADHAAR", "VID", "CARD", "ABHA", "BANK_ACCOUNT", "UAN") and "@" not in v:
        return _keep_last(v, 4)
    if type_id == "PHONE":
        return _keep_last(v, 3)
    if type_id in ("EMAIL", "UPI", "ABHA"):
        user, _, host = v.partition("@")
        return f"{user[:1]}***@{host}"
    if type_id in ("PAN", "PASSPORT", "VOTER_ID", "DRIVING_LICENCE", "VEHICLE", "GSTIN"):
        return _keep_last(v, 2)
    if type_id == "NAME":
        return " ".join(p[:1] + "***" for p in v.split())
    if type_id == "IP":
        return re.sub(r"\.\d+\.\d+$", ".x.x", v)
    if type_id == "DOB":
        return "XX/XX/XXXX"
    return f"[{TYPES[type_id].label}]"


def normalise(type_id: str, value: str) -> str:
    """Canonical form, so +91 98xxx and 098xxx fingerprint to the same person."""
    v = str(value).strip()
    if type_id == "PHONE":
        return re.sub(r"\D", "", v)[-10:]
    if type_id in ("AADHAAR", "ABHA", "VID", "CARD", "BANK_ACCOUNT", "UAN") and "@" not in v:
        return re.sub(r"\D", "", v)
    if type_id in ("EMAIL", "UPI", "ABHA"):
        return v.lower()
    return re.sub(r"[\s-]", "", v).upper()
