"""Indian person-name detection.

A character n-gram logistic regression scores single words, so it generalises to names that are in no list. Context
(a title such as "Shri", a label such as "Name:") then raises or lowers the score of the whole span. Runs offline.
"""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

HONORIFICS = {"Mr", "Mrs", "Ms", "Dr", "Shri", "Smt", "Sri", "Kum", "Prof", "Adv", "Er", "Late"}
TITLE = re.compile(r"(?:\b(?:Mr|Mrs|Ms|Dr|Shri|Smt|Sri|Kum|Prof|Adv|Er)\.?|श्री|श्रीमती|सुश्री)\s*$")
LABEL = re.compile(r"(?:\b(?:name|patient|customer|employee|nominee|contact person|applicant|beneficiary|guardian|father|"
                   r"mother|spouse|s/o|d/o|w/o|c/o|dear|i am|this is|regards|thanks|caller|candidate|user|for|by|from|"
                   r"holder|spoke (?:to|with)|called|payee|attn|consignee|assigned to))\s*[:,\-=]?\s*[\"']?\s*$", re.I)
STRONG = re.compile(r"(?:name|patient|nominee|applicant|beneficiary|dear|guardian|i am|holder|s/o|d/o|w/o|c/o|payee|attn|"
                    r"consignee|contact person)\s*[:,\-=]?\s*[\"']?\s*$", re.I)
PLACE = re.compile(r"^\s*(?:Nagar|Road|Rd|Street|St|Marg|Colony|Chowk|Vihar|Puram|Pur|Layout|Sector|Hospital|Clinic|Stores?|"
                   r"Traders|Enterprises|Foods?|Pvt|Private|Ltd|Limited|LLP|Industries|Sons|& Sons|Market|Bazaar|Station|"
                   r"University|College|School|Bank|Park|Garden|Apartments?|Towers?|Temple|Lane|Cross|Main|Hall|Hotel|Mall|Plaza|Bhavan|Bhawan|Complex|Motors|Agro)\b")
SPAN = re.compile(r"\b[A-Z][a-z]{1,14}(?:[ ](?:[A-Z]\.?(?=[ ])|[A-Z][a-z]{1,14})){0,3}\b")


def grams(word: str) -> list[str]:
    w = f"^{word.lower()}$"
    return [w[i:i + n] for n in (2, 3, 4) for i in range(len(w) - n + 1)]


@lru_cache(maxsize=1)
def _model() -> dict:
    m = json.loads((Path(__file__).parent / "names_model.json").read_text())
    m["names"], m["other"] = set(m["names"]), set(m["other"])
    return m


@lru_cache(maxsize=50_000)
def word_score(word: str) -> float:
    """Probability that one word is part of an Indian person name."""
    m, w = _model(), word.lower().strip(".")
    if len(w) < 2:
        return 0.5
    if w in m["names"]:
        return 0.97
    if w in m["other"]:
        return 0.03
    z = m["bias"] + sum(m["weights"].get(g, 0.0) for g in set(grams(w)))
    return 1 / (1 + math.exp(-z))


def span_score(text: str) -> float:
    """Average score over the words of a possible full name."""
    words = [w for w in re.split(r"[\s.]+", text) if len(w) > 1]
    return sum(map(word_score, words)) / len(words) if words else 0.0


def _known_other(word: str) -> bool:
    return word.lower().strip(".") in _model()["other"]


def find_names(text: str) -> list[tuple[int, int, float, str]]:
    """(start, end, confidence, reason) for each likely person name in free text."""
    out = []
    for m in SPAN.finditer(text):
        parts = [(p.start() + m.start(), p.end() + m.start(), p.group()) for p in re.finditer(r"\S+", m.group())]
        # drop leading and trailing words that are not names ("Dear Ravi Kumar", "Priya Nair Invoice"). Beside a word that
        # does look like a name, an unfamiliar word is kept: it is usually a surname the model has not met
        anchored = any(word_score(w) >= 0.6 for *_, w in parts)
        floor = 0.12 if anchored else 0.35

        def junk(w: str, floor: float = floor) -> bool:
            return w.strip(".") in HONORIFICS or _known_other(w) or word_score(w) < floor

        full = [p for p in parts if p[2].strip(".") not in HONORIFICS]
        while parts and (junk(parts[0][2]) or len(parts[0][2].strip(".")) < 2 and len(parts) == 1):
            parts.pop(0)
        while parts and junk(parts[-1][2]):
            parts.pop()
        # the label may sit before the span, or be a trimmed part of it ("Dear Ravi")
        lead = text[max(0, m.start() - 24):m.start()]
        near = text[max(0, m.start() - 24):parts[0][0]] if parts else lead
        titled, strong, weak = (bool(p.search(lead) or p.search(near)) for p in (TITLE, STRONG, LABEL))
        if not parts and (titled or strong):
            # "Name: Xyz Abc" with two unfamiliar words, none of them a known non-name
            words = [(p.start() + m.start(), p.end() + m.start(), p.group()) for p in re.finditer(r"\S+", m.group())]
            if len(words) >= 2 and not any(_known_other(w) for *_, w in words):
                parts = words
        elif strong and len(full) >= 2 and not any(_known_other(w) for *_, w in full):
            parts = full  # the label vouches for the whole span
        if len(parts) > 1 and any(PLACE.match(w) for *_, w in parts[1:]):
            continue
        if not parts or PLACE.match(text[parts[-1][1]:parts[-1][1] + 20]):
            continue
        s, e = parts[0][0], parts[-1][1]
        words = [w for *_, w in parts if len(w.strip(".")) > 1]
        score = span_score(text[s:e])
        if len(parts) == 1:
            conf = score * (0.95 if titled or strong else 0.62 if weak else 0.35)
        elif titled or strong:
            conf = max(score, 0.7)
        else:
            # one clear name word carries a less familiar partner
            conf = max(score, 0.85 * max(map(word_score, words))) * (0.92 if weak else 0.85) if anchored else score * 0.85
        if conf >= 0.55:
            out.append((s, e, round(min(conf, 0.99), 2),
                        "after a title or name label" if titled or strong or weak else "looks like an Indian full name"))
    return out
