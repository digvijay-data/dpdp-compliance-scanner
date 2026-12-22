"""Synthetic Indian identifiers. Nothing here belongs to a real person on purpose:

- Aadhaar numbers start with 9999, the pattern of UIDAI's published test numbers, with a correct check digit.
- PANs use the serial 0000, which is outside the range PANs are issued in (0001 to 9999).
- Emails use the reserved .example domain. Card numbers use the 4111 11 test prefix.
- Mobile numbers are random: India has no reserved fictional range, so a match with a real number is chance.
"""

from __future__ import annotations

import random
import string
from datetime import date, timedelta

from dpdpscan import checks

from .names_train import FIRST, LAST

CITIES = [("Lucknow", "226010"), ("Kanpur", "208001"), ("Jaipur", "302001"), ("Pune", "411004"), ("Indore", "452001"), ("Patna", "800001"),
          ("Bengaluru", "560034"), ("Chennai", "600017"), ("Aligarh", "202001"), ("Surat", "395003")]
AREAS = ["Shanti Nagar", "Gandhi Road", "Civil Lines", "Model Town", "MG Road", "Station Road", "Lake View Colony", "Sector 14"]
CONDITIONS = ["Type 2 diabetes", "Hypertension", "Asthma", "Hypothyroidism", "Pregnancy, second trimester", "Migraine", "Iron deficiency"]


class Synth:
    def __init__(self, seed: int, first: list[str] = FIRST, last: list[str] = LAST):
        self.r = random.Random(seed)
        self.first, self.last = first, last

    def digits(self, n: int) -> str:
        return "".join(self.r.choices(string.digits, k=n))

    def name(self) -> str:
        return f"{self.r.choice(self.first).title()} {self.r.choice(self.last).title()}"

    def aadhaar(self, spaced: bool = False) -> str:
        body = "9999" + self.digits(7)
        d = body + checks.verhoeff_digit(body)
        return f"{d[:4]} {d[4:8]} {d[8:]}" if spaced else d

    def pan(self, surname: str = "") -> str:
        u = string.ascii_uppercase
        return "".join(self.r.choices(u, k=3)) + "P" + (surname[:1].upper() or self.r.choice(u)) + "0000" + self.r.choice(u)

    def company_pan(self) -> str:
        u = string.ascii_uppercase
        return "".join(self.r.choices(u, k=3)) + "C" + self.r.choice(u) + "0000" + self.r.choice(u)

    def gstin(self, pan: str) -> str:
        body = self.r.choice(["09", "27", "29", "07"]) + pan + "1Z"
        return body + checks.gstin_check(body)

    def phone(self) -> str:
        while True:
            p = self.r.choice("6789") + self.digits(9)
            if checks.mobile_ok(p):
                return p

    def email(self, name: str) -> str:
        a, b = name.lower().split()[0], name.lower().split()[-1]
        return self.r.choice([f"{a}.{b}", f"{a}{b[0]}{self.r.randint(1, 99)}", f"{b}.{a}"]) + "@" + self.r.choice(["mail.example", "inbox.example", "post.example"])

    def upi(self, name: str) -> str:
        return f"{name.lower().split()[0]}.{self.digits(4)}@{self.r.choice(['okaxis', 'ybl', 'paytm', 'oksbi'])}"

    def card(self) -> str:
        body = "411111" + self.digits(9)
        return body + checks.luhn_digit(body)

    def account(self) -> str:
        return self.r.choice("123456789") + self.digits(self.r.choice([10, 13]))

    def ifsc(self) -> str:
        return self.r.choice(["HDFC", "SBIN", "ICIC", "PUNB"]) + "0" + self.digits(6)

    def address(self) -> str:
        city, pin = self.r.choice(CITIES)
        return f"Flat {self.r.randint(1, 90)}, {self.r.choice(AREAS)}, {city} {pin}"

    def day(self, a: date, b: date) -> date:
        return a + timedelta(days=self.r.randint(0, (b - a).days))

    def voter(self) -> str:
        return "".join(self.r.choices(string.ascii_uppercase, k=3)) + self.digits(7)

    def passport(self) -> str:
        return self.r.choice("KLMNPRST") + self.r.choice("123456789") + self.digits(5) + self.r.choice("123456789")

    def licence(self) -> str:
        return f"{self.r.choice(['UP32', 'MH12', 'KA05', 'DL08'])} {self.r.randint(2005, 2024)}{self.digits(7)}"

    def abha(self) -> str:
        d = "9" + self.digits(13)
        return f"{d[:2]}-{d[2:6]}-{d[6:10]}-{d[10:]}"

    def ip(self) -> str:
        return f"49.{self.r.randint(32, 47)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"
