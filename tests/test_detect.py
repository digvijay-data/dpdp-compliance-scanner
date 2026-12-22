import pytest

from data.synth import Synth
from dpdpscan import checks
from dpdpscan.catalog import mask
from dpdpscan.detect import detect, parse_date, redact

s = Synth(5)


def types(text):
    return [m.type for m in detect(text)]


def test_verhoeff_catches_every_single_digit_error():
    a = s.aadhaar()
    assert checks.aadhaar_ok(a)
    for i in range(12):
        for d in "0123456789":
            if d != a[i]:
                assert not checks.verhoeff_ok(a[:i] + d + a[i + 1:])


def test_random_numbers_pass_the_aadhaar_check_about_one_time_in_ten():
    ok = sum(checks.verhoeff_ok(s.digits(12)) for _ in range(5000))
    assert 400 < ok < 600


def test_published_uidai_test_number():
    assert checks.aadhaar_ok("9999 4105 7058")


def test_gstin_and_card_checks():
    g = s.gstin(s.pan())
    assert checks.gstin_ok(g) and not checks.gstin_ok(g[:-1] + ("A" if g[-1] != "A" else "B"))
    assert checks.card_ok("4111 1111 1111 1111") and not checks.card_ok("4111 1111 1111 1112")


@pytest.mark.parametrize("prefix", ["Order", "AWB", "UTR", "request_id=", "Invoice no", "Tracking"])
def test_aadhaar_shaped_references_are_ignored(prefix):
    assert types(f"{prefix} {s.aadhaar()} processed") == []


def test_labelled_aadhaar_with_a_typo_is_still_reported():
    a = s.aadhaar()
    m = detect(f"Aadhaar number: {a[:-1]}{(int(a[-1]) + 1) % 10}")
    assert [x.type for x in m] == ["AADHAAR"] and not m[0].valid


def test_devanagari_digits():
    a = s.aadhaar(True).translate(str.maketrans("0123456789", "०१२३४५६७८९"))
    assert types(f"आधार संख्या {a}") == ["AADHAAR"]


def test_company_pan_and_role_mailbox_are_not_personal():
    assert types("PAN AAACS0000K, write to support@shop.example or grievance.officer@shop.example") == []


def test_masked_values_are_recognised_as_masked():
    m = detect("Aadhaar XXXX XXXX 1234")
    assert m[0].masked and redact("Aadhaar XXXX XXXX 1234") == "Aadhaar XXXX XXXX 1234"


def test_health_term_needs_a_person():
    assert types("Diabetes awareness week starts on Monday") == []
    assert "HEALTH" in types(f"Patient {s.name()} has diabetes")


def test_redaction_removes_every_raw_value():
    n, p, a = s.name(), s.phone(), s.aadhaar(True)
    text = f"Name: {n}, mobile {p}, Aadhaar {a}"
    for style in ("mask", "tag"):
        out = redact(text, style=style)
        assert n not in out and p not in out and a not in out
    assert detect(redact(text, style="tag")) == []


def test_masks_hide_enough():
    assert mask("AADHAAR", "999941057058") == "XXXXXXXX7058"
    assert mask("PHONE", "+91 98765 43210").endswith("210") and "9876" not in mask("PHONE", "+91 98765 43210")
    assert mask("EMAIL", "ravi.kumar@mail.example") == "r***@mail.example"


def test_dates_are_day_first():
    assert parse_date("03/04/2001").month == 4
    assert parse_date("31/02/2001") is None


def test_empty_and_odd_input():
    assert detect("") == [] and detect("\x00\n\n") == []
