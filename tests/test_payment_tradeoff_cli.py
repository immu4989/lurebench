"""Opt-in joint miss-count and face-value diagnostics on synthetic Bench cells."""

import json
import re
from collections import OrderedDict
from copy import deepcopy
from hashlib import sha256

import pytest

from lurebench import cli
from lurebench.payment_exposure import payment_exposure
from lurebench.payment_tradeoff import payment_tradeoff

CHANGE = "--missed-change"
PIN = "--expected-sha256"
SYNTHETIC_ID = "0123456789abcdef" * 2
POSSIBLE = {
    "baseline": "referred",
    "candidate": "unknown",
    "label": "unresolved",
    "payments": 3,
    "usd_cents": 12,
}
REMOVED = {
    "baseline": "not_referred",
    "candidate": "referred",
    "label": "fraud",
    "payments": 1,
    "usd_cents": 7,
}


def _table(*rows):
    return {"schema": "lure-payment-cells-v1", "cells": list(rows)}


EXAMPLE = json.dumps(_table(POSSIBLE, REMOVED)).encode() + b"\r\n"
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
    "change,bounds",
    [
        (-10_000, None),
        (-1, {"low": -7, "high": -7}),
        (0, {"low": -6, "high": 3}),
        (1, {"low": -5, "high": 4}),
        (2, {"low": 5, "high": 5}),
        (10_000, None),
    ],
)
def test_tradeoff_is_the_only_addition_to_the_pinned_report(cells, capsys, change, bounds):
    # One 7-cent miss is removed. Of three possible new misses totaling 12 cents,
    # one can carry 1..10 cents, two 2..11, and all three must carry exactly 12.
    report = _run(capsys, cells, PIN, DIGEST, CHANGE, str(change))
    tradeoff = report.pop("tradeoff")
    assert report == payment_exposure(json.loads(EXAMPLE))
    expected = {
        "schema": "lure-payment-tradeoff-v1",
        "basis": "cells",
        "missed_change": change,
        "feasible": bounds is not None,
        "usd_cents": bounds,
        "fewer_misses_more_value_possible": False,
        "more_misses_less_value_possible": True,
        "same_misses_different_value_possible": True,
    }
    # JSON distinguishes booleans from integers even when Python equality does not.
    assert json.dumps(tradeoff, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_flag_is_optional_and_pin_binds_exact_bytes(cells, capsys):
    default = _run(capsys, cells)
    assert "tradeoff" not in default
    unpinned = _run(capsys, cells, f"{CHANGE}=0")
    assert unpinned == _run(capsys, cells, CHANGE, "0", PIN, DIGEST)
    assert unpinned.pop("tradeoff")["usd_cents"] == {"low": -6, "high": 3}
    assert unpinned == default
    changed = EXAMPLE.replace(b"\r\n", b"\n")
    cells.write_bytes(changed)
    _run(capsys, cells, CHANGE, "0", PIN, DIGEST, expected=2)
    repinned = _run(capsys, cells, CHANGE, "0", PIN, sha256(changed).hexdigest())
    assert repinned["tradeoff"]["usd_cents"] == {"low": -6, "high": 3}


def test_one_cent_per_payment_precludes_reversals_despite_unknown_decisions(cells, capsys):
    # Both marginal changes span -3..3, but in any one world they are identical.
    row = dict(POSSIBLE, baseline="unknown", usd_cents=3)
    cells.write_bytes(json.dumps(_table(row)).encode())
    result = _run(capsys, cells, f"{CHANGE}=-2")["tradeoff"]
    assert result["usd_cents"] == {"low": -2, "high": -2}
    assert result["fewer_misses_more_value_possible"] is False
    assert result["more_misses_less_value_possible"] is False
    assert result["same_misses_different_value_possible"] is False


@pytest.mark.parametrize(
    "bad",
    [
        "", "+1", "-0", "00", "01", "-01", " 1", "1 ", "1\n", "1.0", "1e0", "1_0",
        "１", "-10001", "10001", "PRIVATE_bad_change", SYNTHETIC_ID, DIGEST,
    ],
)
def test_noncanonical_or_out_of_range_change_fails_privately(cells, capsys, bad):
    _run(capsys, cells, PIN, DIGEST, CHANGE, bad, expected=2)


@pytest.mark.parametrize(
    "flags",
    [
        (CHANGE,),
        ("--missed-ch", "1"),
        (CHANGE, "0", CHANGE, "0"),
        (f"{CHANGE}=-1", CHANGE, "1"),
        (CHANGE, "0", PIN, DIGEST, f"{PIN}={DIGEST}"),
        (CHANGE, "0", PIN, DIGEST.upper()),
        (CHANGE, "0", "PRIVATE_extra_argument"),
    ],
)
def test_missing_abbreviated_repeated_or_unsupported_options_fail(cells, capsys, flags):
    _run(capsys, cells, *flags, expected=2)


REGISTER = {
    "schema": "lurescope-payment-register-v1",
    "payments": [
        {
            "id": SYNTHETIC_ID,
            "baseline": "referred",
            "candidate": "unknown",
            "label": "unresolved",
            "usd_cents": 12,
        }
    ],
}


@pytest.mark.parametrize("data", [REGISTER, _table(dict(POSSIBLE, id=SYNTHETIC_ID))])
def test_matching_pin_does_not_admit_or_disclose_private_rows(cells, capsys, data):
    raw = json.dumps(data).encode()
    cells.write_bytes(raw)
    _run(capsys, cells, CHANGE, "0", PIN, sha256(raw).hexdigest(), expected=2)


def test_api_preserves_cell_order_and_amounts_even_for_infeasible_targets():
    data = json.loads(EXAMPLE)
    original = deepcopy(data)
    assert payment_tradeoff(data, 0)["usd_cents"] == {"low": -6, "high": 3}
    assert data == original
    assert payment_tradeoff(data, 3)["usd_cents"] is None
    assert data == original


class _Integer(int):
    pass


class _String(str):
    pass


@pytest.mark.parametrize(
    "bad", [True, False, _Integer(1), 0.0, "0", None, [], {}, -10_001, 10_001]
)
def test_api_requires_a_plain_bounded_integer(bad):
    with pytest.raises(ValueError):
        payment_tradeoff(json.loads(EXAMPLE), bad)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        REGISTER,
        OrderedDict(_table(POSSIBLE)),
        dict(_table(POSSIBLE), schema="lure-payment-cells-v2"),
        dict(_table(POSSIBLE), missed_change=0),
        dict(_table(), cells=(POSSIBLE,)),
        _table(),
        _table(OrderedDict(POSSIBLE)),
        _table(dict(POSSIBLE, id=SYNTHETIC_ID)),
        _table({k: v for k, v in POSSIBLE.items() if k != "label"}),
        _table(dict(POSSIBLE, baseline="fraud")),
        _table(dict(POSSIBLE, candidate=_String("unknown"))),
        _table(dict(POSSIBLE, label="unknown")),
        _table(dict(POSSIBLE, payments=True)),
        _table(dict(POSSIBLE, payments=0)),
        _table(dict(POSSIBLE, usd_cents=12.0)),
        _table(dict(POSSIBLE, usd_cents=_Integer(12))),
        _table(dict(POSSIBLE, usd_cents=2)),
        _table(dict(POSSIBLE, usd_cents=300_000_000_001)),
        _table(POSSIBLE, REMOVED, dict(POSSIBLE, usd_cents=4)),
        _table(dict(POSSIBLE, payments=10_000, usd_cents=10_000), REMOVED),
    ],
)
def test_api_rejects_malformed_cells_even_for_unreachable_change(bad):
    original = deepcopy(bad)
    with pytest.raises(ValueError):
        payment_tradeoff(bad, -10_000)
    assert bad == original
