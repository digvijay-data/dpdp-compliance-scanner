from fastapi.testclient import TestClient

from api.main import app
from data.synth import Synth

c, s = TestClient(app), Synth(77)


def test_health():
    assert c.get("/health").json()["status"] == "ok"


def test_detect_never_echoes_raw_values_in_findings():
    p = s.phone()
    r = c.post("/detect", json={"text": f"mobile {p}"}).json()
    assert r["findings"][0]["type"] == "PHONE" and p not in str(r)


def test_scan_and_redact():
    a = s.aadhaar()
    files = {"files": ("kyc.txt", f"Aadhaar {a}".encode())}
    r = c.post("/scan", files=files)
    assert r.status_code == 200 and r.json()["inventory"][0]["type"] == "AADHAAR" and a not in r.text
    out = c.post("/redact", files={"file": ("kyc.txt", f"Aadhaar {a}".encode())})
    assert out.content.decode() == f"Aadhaar XXXXXXXX{a[-4:]}"


def test_bad_input():
    assert c.post("/scan", files={"files": ("a.txt", b"x")}, data={"policy": "breech: 1"}).status_code == 422
    assert c.post("/redact", files={"file": ("a.pdf", b"x")}).status_code == 415
    assert c.post("/scan", files={"files": ("a.pdf", b"%PDF nope")}).status_code == 422
