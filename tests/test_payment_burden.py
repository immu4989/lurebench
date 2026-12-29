"""Conditional benign referral bounds on synthetic aggregate payment cells."""

from copy import deepcopy
from itertools import product

import pytest

from lurebench.payment_burden import payment_burden

MAX_CENTS = 100_000_000_000
SCHEMA = "lure-payment-cells-v1"


def _cell(n=1, cents=1, baseline="unknown", candidate="unknown", label="unresolved"):
    return {
        "payments": n, "usd_cents": cents,
        "baseline": baseline, "candidate": candidate, "label": label,
    }


def _table(*cells):
    return {"schema": SCHEMA, "cells": list(cells)}


def _assert_exact(actual, expected):
    # Equality alone would accept True for 1 or float-valued cents.
    assert type(actual) is type(expected)
    assert actual == expected
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_exact(value, expected[key])


def _report(target, counts=None, cents=None):
    return {
        "schema": "lure-payment-burden-v1",
        "basis": "cells",
        "missed_change": target,
        "feasible": counts is not None,
        "benign_referred": None if counts is None else {
            "payments": {"low": counts[0], "high": counts[1]},
            "usd_cents": {"low": cents[0], "high": cents[1]},
        },
    }


@pytest.mark.parametrize("target", [-10_000, -9_999, 0, 4_321, 9_999, 10_000])
def test_maximum_cohort_at_full_face_value(target):
    data = _table(_cell(10_000, 10_000 * MAX_CENTS))
    # Exactly |target| fraud switches suffice; all remaining rows can be benign.
    n = 10_000 - abs(target)
    value = n * MAX_CENTS
    _assert_exact(payment_burden(data, target), _report(target, (-n, n), (-value, value)))


@pytest.mark.parametrize("target", [-10_000, 0, 10_000])
def test_infeasible_is_not_zero_burden(target):
    data = _table(_cell(baseline="referred", candidate="not_referred", label="fraud"))
    _assert_exact(payment_burden(data, target), _report(target))


def test_all_27_distinct_cells_at_the_one_cent_floor():
    decisions = ("referred", "not_referred", "unknown")
    states = product(decisions, decisions, ("fraud", "benign", "unresolved"))
    data = _table(*(_cell(1, 1, *state) for state in states))
    # Four gains per benign or unresolved label, only one forced benign loss.
    # Resolve the other loss as fraud; a known fraud switch can offset its miss.
    _assert_exact(payment_burden(data, 0), _report(0, (-7, 7), (-7, 7)))


def test_split_limits_are_order_independent_and_calls_are_isolated():
    total = 6_000 * MAX_CENTS + 4_000
    data = _table(
        _cell(9_999, total, "not_referred", "referred"),
        _cell(1, MAX_CENTS, "referred", "not_referred", "benign"),
    )
    # The 3,998 fraud switches take either the cap or one cent each.
    # Subtract the fixed benign removal from the remaining 6,001 additions.
    cents = (total - 3_999 * MAX_CENTS, total - 3_998 - MAX_CENTS)
    expected = _report(-3_998, (6_000, 6_000), cents)
    original = deepcopy(data)
    result = payment_burden(data, missed_change=-3_998)
    _assert_exact(result, expected)
    assert data == original
    result["benign_referred"]["usd_cents"]["low"] = 0
    _assert_exact(payment_burden(data, -3_998), expected)
    _assert_exact(payment_burden(_table(*reversed(data["cells"])), -3_998), expected)
    assert data == original


class _Integer(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize("bad", [
    -10_001, 10_001, True, False, 0.0, -1.5, "0", None, [], _Integer(1),
])
def test_requires_plain_bounded_missed_change(bad):
    with pytest.raises(ValueError):
        payment_burden(_table(_cell()), bad)


@pytest.mark.parametrize("bad", [
    None, {}, _table(), _table(None),
    {"schema": "lurescope-payment-register-v1", "payments": []},
    dict(_table(_cell()), schema="lure-payment-cells-v2"),
    dict(_table(_cell()), schema=_Text(SCHEMA)),
    {_Text("schema"): SCHEMA, "cells": [_cell()]},
    dict(_table(_cell()), cells=(_cell(),)),
    dict(_table(_cell()), extra=True),
    _table(dict(_cell(), id="a" * 32)),
    _table({k: v for k, v in _cell().items() if k != "label"}),
    _table({_Text(k): v for k, v in _cell().items()}),
    _table(_cell(), _cell(label="benign"), _cell(2, 7)),
    _table(_cell(baseline="unresolved")),
    _table(_cell(candidate=_Text("unknown"))),
    _table(_cell(label="unknown")),
    _table(_cell(True)), _table(_cell(1.0)), _table(_cell(_Integer(1))),
    _table(_cell(cents=True)), _table(_cell(cents=1.0)), _table(_cell(cents=_Integer(1))),
    _table(_cell(0, 0)), _table(_cell(-1)), _table(_cell(10_001, 10_001)),
    _table(_cell(10_000, 10_000), _cell(label="benign")),
    _table(_cell(2, 1)), _table(_cell(2, 2 * MAX_CENTS + 1)),
    _table(_cell(), _cell(cents=0, label="benign")),
])
def test_revalidates_entire_table_even_for_extreme_target(bad):
    original = deepcopy(bad)
    with pytest.raises(ValueError):
        payment_burden(bad, -10_000)
    assert bad == original
