"""Public payment review contract, validation and full-capacity cell tables."""

from copy import deepcopy

import pytest

from lurebench.payment_review import payment_review

MAX_CENTS = 100_000_000_000
SCHEMA = "lure-payment-cells-v1"


def _cell(n=1, cents=1, baseline="unknown", candidate="unknown", label="unresolved"):
    return {
        "payments": n,
        "usd_cents": cents,
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
    }


def _table(*cells):
    return {"schema": SCHEMA, "cells": list(cells)}


def _bounds(count, low, high):
    return {
        "payments": {"low": count, "high": count},
        "usd_cents": {"low": low, "high": high},
    }


def _assert_exact(actual, expected):
    # Equality alone accepts booleans, floats and subclasses as integers.
    assert type(actual) is type(expected)
    assert actual == expected
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_exact(value, expected[key])


def test_incomplete_cells_and_a_known_change_can_all_be_uninformative():
    data = _table(
        _cell(label="benign"),
        _cell(baseline="not_referred", candidate="not_referred"),
        _cell(baseline="referred", candidate="not_referred", label="fraud"),
    )
    _assert_exact(payment_review(data, 10_000), {
        "schema": "lure-payment-review-v1",
        "basis": "cells",
        "budget": 10_000,
        "informative": 0,
        "selected": 0,
        "initial_width": {"payments": 0, "usd_cents": 0},
        "best_reduction": _bounds(0, 0, 0),
        "remaining_width": _bounds(0, 0, 0),
    })


@pytest.mark.parametrize("budget", [0, 9_999, 10_000])
def test_maximum_width_and_face_value_use_whole_payment_reviews(budget):
    data = _table(_cell(10_000, 10_000 * MAX_CENTS))
    gain = 2 * budget
    left = 20_000 - gain
    _assert_exact(payment_review(data, budget), {
        "schema": "lure-payment-review-v1",
        "basis": "cells",
        "budget": budget,
        "informative": 10_000,
        "selected": budget,
        "initial_width": {"payments": 20_000, "usd_cents": 20_000 * MAX_CENTS},
        "best_reduction": _bounds(gain, gain * MAX_CENTS, gain * MAX_CENTS),
        "remaining_width": _bounds(left, left * MAX_CENTS, left * MAX_CENTS),
    })


def test_large_competing_cells_preserve_input_and_reverse_remaining_endpoints():
    # The width-two cell can have 4,000 caps, one 42 and 3,999 ones.
    # Balanced, 4,041 rows instead have one cent above half the cap.
    data = _table(
        _cell(2_000, 2_000 * MAX_CENTS, baseline="referred"),
        _cell(8_000, 4_000 * MAX_CENTS + 4_041),
    )
    original = deepcopy(data)
    expected = {
        "schema": "lure-payment-review-v1",
        "basis": "cells",
        "budget": 6_001,
        "informative": 10_000,
        "selected": 6_001,
        "initial_width": {"payments": 18_000, "usd_cents": 10_000 * MAX_CENTS + 8_082},
        "best_reduction": _bounds(12_002, 6_001 * MAX_CENTS + 8_082, 10_000 * MAX_CENTS + 84),
        "remaining_width": _bounds(5_998, 7_998, 3_999 * MAX_CENTS),
    }
    result = payment_review(data, 6_001)
    _assert_exact(result, expected)
    assert data == original
    _assert_exact(payment_review(_table(*reversed(data["cells"])), 6_001), expected)
    result["best_reduction"]["usd_cents"]["low"] = 0
    _assert_exact(payment_review(data, 6_001), expected)
    assert data == original


class _Integer(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize("bad", [-1, 10_001, False, True, 0.0, 1.5, "1", None, [], _Integer(1)])
def test_budget_must_be_a_plain_bounded_integer(bad):
    with pytest.raises(ValueError):
        payment_review(_table(_cell()), bad)


@pytest.mark.parametrize("bad", [
    None, {}, _table(), _table(None),
    {"schema": "lurescope-payment-register-v1", "payments": []},
    dict(_table(_cell()), schema=_Text(SCHEMA)),
    dict(_table(_cell()), cells=(_cell(),)),
    dict(_table(_cell()), extra=True),
    _table(dict(_cell(), id="a" * 32)),
    _table(_cell(baseline="unresolved")),
    _table(_cell(candidate=_Text("unknown"))),
    _table(_cell(label="unknown")),
    _table(_cell(True)), _table(_cell(1.0)), _table(_cell(_Integer(1))),
    _table(_cell(cents=True)), _table(_cell(cents=1.0)), _table(_cell(cents=_Integer(1))),
    _table(_cell(0, 0)), _table(_cell(2, 1)), _table(_cell(2, 2 * MAX_CENTS + 1)),
    _table(_cell(), _cell(label="benign"), _cell(2, 7)),
    _table(_cell(10_000, 10_000), _cell(label="benign")),
    _table(_cell(), _cell(cents=0, label="benign")),
])
def test_revalidates_entire_table_even_at_zero_budget(bad):
    original = deepcopy(bad)
    with pytest.raises(ValueError):
        payment_review(bad, 0)
    assert bad == original
