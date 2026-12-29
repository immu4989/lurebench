"""Conditional benign referral changes on synthetic aggregate cells."""

import json
import re
from hashlib import sha256
from unittest.mock import Mock

import pytest

from lurebench import cli
from lurebench.payment_exposure import payment_exposure
from lurebench.payment_review import payment_review
from lurebench.payment_tradeoff import payment_tradeoff

FLAG = "--include-burden"
CHANGE = "--missed-change"
RAW = json.dumps({
    "schema": "lure-payment-cells-v1",
    "cells": [
        {"baseline": "not_referred", "candidate": "referred", "label": "fraud",
         "payments": 1, "usd_cents": 7},
        {"baseline": "unknown", "candidate": "unknown", "label": "unresolved",
         "payments": 2, "usd_cents": 12},
    ],
}).encode() + b"\r\n"
DIGEST = sha256(RAW).hexdigest()
PIN = ("--expected-sha256", DIGEST)


@pytest.fixture
def cells(tmp_path):
    path = tmp_path.resolve() / "private-cells.json"
    path.write_bytes(RAW)
    return path


def _run(capsys, cells, *args, expected=0):
    before = cells.read_bytes()
    try:
        status = cli.main(["payment-exposure", str(cells), *args])
    except SystemExit as exc:  # argparse rejects some options before dispatch.
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    assert cells.read_bytes() == before
    assert list(cells.parent.iterdir()) == [cells]
    for stream in (out, err):
        assert "private-" not in stream and str(cells.parent) not in stream
        assert "Traceback" not in stream and not re.search(r"[0-9a-fA-F]{32}", stream)
    if expected == 2:
        assert not out and err.strip()
        return
    assert not err
    return json.loads(out)


def _bounds(count, cents):
    return {
        "payments": {"low": -count, "high": count},
        "usd_cents": {"low": -cents, "high": cents},
    }


# One 7-cent miss is removed. At K=0 one unresolved payment must be a new
# miss, leaving at most 11 cents for the other. At K=1 both must be fraud.
@pytest.mark.parametrize("change,bounds", [
    (-10_000, None), (-1, _bounds(2, 12)), (0, _bounds(1, 11)),
    (1, _bounds(0, 0)), (2, None), (10_000, None),
])
def test_burden_only_augments_the_tradeoff_report(capsys, cells, change, bounds):
    data = json.loads(RAW)
    original = _run(capsys, cells, f"{CHANGE}={change}")
    assert original == {**payment_exposure(data), "tradeoff": payment_tradeoff(data, change)}
    report = _run(capsys, cells, *PIN, CHANGE, str(change), FLAG)
    burden = report.pop("burden")
    assert report == original
    expected = {
        "schema": "lure-payment-burden-v1",
        "basis": "cells",
        "missed_change": change,
        "feasible": bounds is not None,
        "benign_referred": bounds,
    }
    # Distinguish JSON booleans from integers, including zero endpoints.
    assert json.dumps(burden, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_zero_miss_change_can_remove_one_benign_referral(capsys, cells):
    data = json.loads(RAW)
    data["cells"][1].update(baseline="referred", candidate="not_referred")
    cells.write_bytes(json.dumps(data).encode())
    report = _run(capsys, cells, FLAG, CHANGE, "0")
    # One of the two stopped referrals must be benign; its amount is unknown.
    assert report["burden"]["benign_referred"] == {
        "payments": {"low": -1, "high": -1},
        "usd_cents": {"low": -11, "high": -1},
    }


@pytest.mark.parametrize("change", [0, 2])
def test_optional_pin_and_independent_review(capsys, cells, change):
    budget = ("--review-budget", "1")
    options = (FLAG, f"{CHANGE}={change}")
    plain = _run(capsys, cells, *options)
    combined = _run(capsys, cells, *budget, *options, *PIN)
    assert plain["burden"]["feasible"] is (change == 0)
    assert combined == {**plain, "review": payment_review(json.loads(RAW), 1)}


def test_default_and_review_only_omit_burden(capsys, cells):
    data = json.loads(RAW)
    default = _run(capsys, cells)
    assert "burden" not in default and default == payment_exposure(data)
    assert _run(capsys, cells, "--review-budget=0") == {
        **default, "review": payment_review(data, 0),
    }


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_help_must_stand_alone(capsys, cells, help_flag):
    with pytest.raises(SystemExit) as exc:
        cli.main(["payment-exposure", help_flag])
    assert exc.value.code == 0
    out, err = capsys.readouterr()
    assert FLAG in out and CHANGE in out and not err
    _run(capsys, cells, *PIN, FLAG, CHANGE, "0", help_flag, expected=2)


@pytest.mark.parametrize("args", [
    (FLAG,), (FLAG, "--review-budget=0"), (FLAG, CHANGE), (FLAG, "--missed-ch", "0"),
    (FLAG, CHANGE, "0", FLAG), (FLAG, CHANGE, "0", f"{CHANGE}=0"),
    (CHANGE, "0", "--include-burde"), (CHANGE, "0", FLAG, "1"),
    (CHANGE, "0", f"{FLAG}="), (CHANGE, "0", f"{FLAG}=true"),
    (CHANGE, "0", f"{FLAG}=0"), (CHANGE, "0", f"{FLAG}=1"),
    (CHANGE, "0", f"{FLAG}=private-value"), (CHANGE, "0", f"{FLAG}={DIGEST}"),
    (CHANGE, "0", FLAG, "--review-budget=-1"),
])
def test_single_presence_only_flag_requires_explicit_change(capsys, cells, args):
    _run(capsys, cells, *PIN, *args, expected=2)


@pytest.mark.parametrize("bad", ["", "-0", "+1", "01", "１", "10001", "-10001", "private-k"])
def test_change_still_must_be_canonical_and_bounded(capsys, cells, bad):
    _run(capsys, cells, FLAG, CHANGE, bad, expected=2)


@pytest.mark.parametrize("output", ["--cells-out", "--review-list-out"])
def test_bench_does_not_offer_private_exports(capsys, cells, output):
    path = cells.parent / "private-output.json"
    _run(capsys, cells, *PIN, FLAG, CHANGE, "0", "--review-budget=1", output, str(path),
         expected=2)


def test_pin_still_binds_exact_bytes(capsys, cells):
    args = (FLAG, CHANGE, "0")
    _run(capsys, cells, *args, PIN[0], DIGEST.upper(), expected=2)
    cells.write_bytes(RAW.replace(b"\r\n", b"\n"))
    _run(capsys, cells, *args, *PIN, expected=2)


def test_infeasible_change_cannot_bypass_cell_validation(capsys, cells):
    data = json.loads(RAW)
    data["cells"][0]["id"] = "a" * 32
    raw = json.dumps(data).encode()
    cells.write_bytes(raw)
    _run(capsys, cells, PIN[0], sha256(raw).hexdigest(), CHANGE, "2", FLAG, expected=2)


def test_analysis_error_withholds_entire_report(capsys, cells, monkeypatch):
    fail = Mock(side_effect=ValueError("private-error " + DIGEST))
    monkeypatch.setattr("lurebench.payment_burden.payment_burden", fail)
    _run(capsys, cells, *PIN, CHANGE, "0", "--review-budget=1", FLAG, expected=2)
    fail.assert_called_once()
