"""Opt-in review of unconditional missed-fraud uncertainty on synthetic Bench cells."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli, payment_review
from lurebench.payment_exposure import payment_exposure
from lurebench.payment_tradeoff import payment_tradeoff

BUDGET = "--review-budget"
CHANGE = "--missed-change"
PIN = "--expected-sha256"
SYNTHETIC_ID = "0123456789abcdef" * 2


def _cell(baseline, candidate, label, payments, usd_cents):
    return {
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
        "payments": payments,
        "usd_cents": usd_cents,
    }


def _table(*rows):
    return json.dumps({"schema": "lure-payment-cells-v1", "cells": rows}).encode() + b"\r\n"


POSSIBLE = _cell("referred", "not_referred", "unresolved", 3, 30_001)
TWO_SIDED = _cell("unknown", "unknown", "fraud", 1, 2_000)
BENIGN = _cell("unknown", "unknown", "benign", 2, 90_000)
UNCHANGED = _cell("not_referred", "not_referred", "unresolved", 4, 45_000)
REMOVED = _cell("not_referred", "referred", "fraud", 1, 9_500)
EXAMPLE = _table(POSSIBLE, TWO_SIDED, BENIGN, UNCHANGED, REMOVED)
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def cells(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_cells.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, cells, *flags, expected=0):
    original = cells.read_bytes()
    try:
        status = cli.main(["payment-exposure", str(cells), *flags])
    except SystemExit as exc:
        assert expected == 2
        status = exc.code
    assert status == expected
    assert cells.read_bytes() == original
    out, err = capsys.readouterr()
    for stream in (out, err):
        assert "PRIVATE_" not in stream and str(cells.parent) not in stream
        assert "Traceback" not in stream
        assert not re.search(r"[a-fA-F0-9]{32}", stream)  # No payment IDs or pins.
    if expected == 2:
        assert not out and err.strip()
        return
    assert not err
    return json.loads(out)


@pytest.mark.parametrize(
    "budget,count,low,high",
    [
        (0, 0, 0, 0),
        (1, 2, 10_001, 29_999),
        (2, 3, 20_001, 33_999),
        (3, 4, 30_001, 34_000),
        (4, 5, 34_001, 34_001),
        (10_000, 5, 34_001, 34_001),
    ],
)
def test_review_is_the_only_addition_to_the_pinned_report(cells, capsys, budget, count, low, high):
    # The two-sided row wins on count but contributes only 4,000 cents of width.
    # The other three prices can be as even as (10001, 10000, 10000) or as
    # concentrated as (29999, 1, 1). The three remaining cells have zero width.
    report = _run(capsys, cells, PIN, DIGEST, BUDGET, str(budget))
    review = report.pop("review")
    assert report == payment_exposure(json.loads(EXAMPLE))
    expected = {
        "schema": "lure-payment-review-v1",
        "basis": "cells",
        "budget": budget,
        "informative": 4,
        "selected": min(budget, 4),
        "initial_width": {"payments": 5, "usd_cents": 34_001},
        "best_reduction": {
            "payments": {"low": count, "high": count},
            "usd_cents": {"low": low, "high": high},
        },
        "remaining_width": {
            "payments": {"low": 5 - count, "high": 5 - count},
            "usd_cents": {"low": 34_001 - high, "high": 34_001 - low},
        },
    }
    # Distinguish JSON numbers from booleans, particularly for budgets 0 and 1.
    assert json.dumps(review, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_default_and_tradeoff_only_reports_omit_review(cells, capsys):
    data = json.loads(EXAMPLE)
    default = _run(capsys, cells)
    assert "review" not in default and default == payment_exposure(data)
    assert _run(capsys, cells, CHANGE, "0", PIN, DIGEST) == {
        **default,
        "tradeoff": payment_tradeoff(data, 0),
    }


@pytest.mark.parametrize("change", [-2, 0, 3, 10_000])
def test_review_is_unconditional_even_for_infeasible_change(cells, capsys, change):
    reviewed = _run(capsys, cells, f"{BUDGET}=2")
    combined = _run(capsys, cells, CHANGE, str(change), BUDGET, "2", PIN, DIGEST)
    assert combined.pop("tradeoff") == payment_tradeoff(json.loads(EXAMPLE), change)
    assert combined == reviewed


def test_incomplete_cells_can_have_no_informative_payments(cells, capsys):
    raw = _table(BENIGN, UNCHANGED, REMOVED)
    cells.write_bytes(raw)
    review = _run(capsys, cells, BUDGET, "9999")["review"]
    assert review == payment_review.payment_review(json.loads(raw), 9_999)
    assert review["informative"] == review["selected"] == 0
    assert review["initial_width"] == {"payments": 0, "usd_cents": 0}


@pytest.mark.parametrize(
    "bad",
    [
        "", "+1", "-1", "-0", "00", "01", "010000", " 1", "1 ", "1\n", "1.0", "1e0",
        "1_0", "１", "1٢", "10001", "PRIVATE_bad_budget", SYNTHETIC_ID, DIGEST,
    ],
)
def test_noncanonical_or_out_of_range_budget_fails_privately(cells, capsys, bad):
    _run(capsys, cells, PIN, DIGEST, BUDGET, bad, expected=2)


@pytest.mark.parametrize(
    "flags",
    [
        (BUDGET,),
        ("--review-bud", "1"),
        (BUDGET, "0", BUDGET, "0"),
        (BUDGET, "0", "--help", BUDGET, "1"),
        ("-h", BUDGET, "PRIVATE_missing"),
        (f"{BUDGET}=1", CHANGE, "0", BUDGET, "2"),
        (BUDGET, "1", CHANGE, "+1"),
        (BUDGET, "1", PIN, DIGEST, f"{PIN}={DIGEST}"),
        (BUDGET, "1", PIN, DIGEST.upper()),
        (BUDGET, "1", "PRIVATE_extra_argument"),
    ],
)
def test_missing_abbreviated_repeated_or_invalid_options_fail(cells, capsys, flags):
    _run(capsys, cells, *flags, expected=2)


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_standalone_help_includes_review_budget(flag, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["payment-exposure", flag])
    assert exc.value.code == 0
    out, err = capsys.readouterr()
    assert BUDGET in out and not err


def test_review_requires_exact_pinned_bytes(cells, capsys):
    cells.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    _run(capsys, cells, BUDGET, "1", PIN, DIGEST, expected=2)


def test_review_failure_never_prints_partial_report_or_private_error(cells, capsys, monkeypatch):
    def reject(data, budget):
        assert data == json.loads(EXAMPLE) and budget == 2
        raise ValueError(f"PRIVATE_review_error: {SYNTHETIC_ID}")

    monkeypatch.setattr(payment_review, "payment_review", reject)
    _run(capsys, cells, CHANGE, "0", PIN, DIGEST, BUDGET, "2", expected=2)


def test_bench_never_writes_a_private_worklist(cells, capsys):
    output = cells.parent / "PRIVATE_list.json"
    _run(capsys, cells, BUDGET, "1", "--review-list-out", str(output), expected=2)
    assert not output.exists()


@pytest.mark.parametrize(
    "raw",
    [
        _table(dict(POSSIBLE, id=SYNTHETIC_ID)),
        _table(dict(POSSIBLE, usd_cents=2)),
        _table(POSSIBLE, POSSIBLE),
    ],
)
def test_zero_budget_still_rejects_invalid_pinned_cells_privately(cells, capsys, raw):
    cells.write_bytes(raw)
    _run(capsys, cells, BUDGET, "0", PIN, sha256(raw).hexdigest(), expected=2)
