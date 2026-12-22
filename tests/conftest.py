import json
from datetime import date

import pytest

from data.generate import build
from dpdpscan.policy import Policy
from dpdpscan.runner import gather, run

TODAY = date(2026, 12, 22)


def _company(tmp, fixed):
    out = tmp / ("fixed" if fixed else "gaps")
    build(out, seed=21, fixed=fixed, n=150)
    r = run(gather([f"shop=sqlite:///{out}/shop.db"], [f"files={out}/files"]), Policy.load(out / "dpdp.yaml"), TODAY)
    return out, r, json.loads((out / "truth.json").read_text())


@pytest.fixture(scope="session")
def company(tmp_path_factory):
    return _company(tmp_path_factory.mktemp("co"), False)


@pytest.fixture(scope="session")
def fixed_company(tmp_path_factory):
    return _company(tmp_path_factory.mktemp("co"), True)
