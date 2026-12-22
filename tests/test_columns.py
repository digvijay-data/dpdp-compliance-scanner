from data.synth import Synth
from dpdpscan.columns import classify, tokens

s = Synth(9)


def kinds(name, values):
    return [(r.type, r.protection) for r in classify(name, values)]


def test_aadhaar_column_found_without_a_helpful_name():
    assert kinds("c4", [s.aadhaar() for _ in range(40)]) == [("AADHAAR", "plain")]


def test_random_12_digit_column_is_not_aadhaar():
    assert kinds("c5", [s.digits(12) for _ in range(200)]) == []


def test_invalid_aadhaar_values_are_counted():
    good = [s.aadhaar() for _ in range(40)]
    bad = [g[:-1] + str((int(g[-1]) + 1) % 10) for g in good[:3]]
    assert classify("aadhaar_no", good + bad)[0].invalid == 3


def test_protection_states():
    import hashlib

    assert kinds("aadhaar", [hashlib.sha256(s.aadhaar().encode()).hexdigest() for _ in range(10)]) == [("AADHAAR", "weakly hashed")]
    assert kinds("pan", ["tok_" + s.digits(16) for _ in range(10)]) == [("PAN", "encrypted")]
    assert kinds("card_no", ["XXXX XXXX XXXX " + s.digits(4) for _ in range(10)]) == [("CARD", "masked")]


def test_mixed_pan_column_counts_individuals_only():
    r = classify("pan", [s.pan() for _ in range(7)] + [s.company_pan() for _ in range(5)])
    assert r[0].type == "PAN" and r[0].count == 7


def test_product_codes_shaped_like_pan():
    assert kinds("code", [f"ABCPK{1000 + i}Z" for i in range(30)]) == []


def test_names_versus_business_names():
    assert kinds("supplier_name", ["Verma Electronics", "Mehta Traders"] * 5) == []
    assert kinds("contact_person_name", [s.name() for _ in range(20)]) == [("NAME", "plain")]


def test_free_text_column():
    vals = ["all good, thanks for the help"] * 10 + [f"my number is {s.phone()}" for _ in range(4)]
    r = classify("remarks", vals)
    assert [(x.type, x.count, x.embedded) for x in r] == [("PHONE", 4, True)]


def test_empty_column_and_tokens():
    assert classify("x", [None, "", "  "]) == []
    assert tokens("customerPhone_No") == "customer phone no"
