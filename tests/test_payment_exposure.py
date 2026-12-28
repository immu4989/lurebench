"""Hand-worked referral comparisons and strict aggregate payment-cell validation."""

from collections import OrderedDict
from copy import deepcopy
from itertools import product

import pytest

from lurebench.payment_exposure import payment_exposure

MAX_CENTS = 100_000_000_000


def _cell(baseline="referred", candidate="not_referred", label="fraud", payments=1, usd_cents=1):
    return {
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
        "payments": payments,
        "usd_cents": usd_cents,
    }


def _table(*cells):
    return {"schema": "lure-payment-cells-v1", "cells": list(cells)}


def _bounds(low, high, cents_low, cents_high):
    return {
        "payments": {"low": low, "high": high},
        "usd_cents": {"low": cents_low, "high": cents_high},
    }


def _exact(payments, usd_cents):
    return _bounds(payments, payments, usd_cents, usd_cents)


def _assert_plain_types(actual, expected):
    # Equality alone would allow booleans or floats in place of integers.
    assert type(actual) is type(expected)
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_plain_types(value, expected[key])


def test_shared_unresolved_labels_cancel_in_changes_but_not_policy_totals():
    # Three new misses have less face value than the one removed miss.
    # Both policies agree on the unresolved cases, whatever their labels.
    data = _table(
        _cell("referred", "not_referred", "fraud", 3, 60),
        _cell("not_referred", "referred", "fraud", 1, 900),
        _cell("referred", "not_referred", "benign", 2, 400),
        _cell("not_referred", "referred", "benign", 1, 50),
        _cell("not_referred", "not_referred", "unresolved", 4, 244),
        _cell("referred", "referred", "unresolved", 5, 105),
    )
    original = deepcopy(data)
    report = payment_exposure(data)
    assert data == original
    expected = {
        "schema": "lure-payment-exposure-v1",
        "total": {"payments": 16, "usd_cents": 1759},
        "incomplete": {"payments": 9, "usd_cents": 349},
        "unresolved": {"payments": 9, "usd_cents": 349},
        "baseline_unknown": {"payments": 0, "usd_cents": 0},
        "candidate_unknown": {"payments": 0, "usd_cents": 0},
        "baseline": {
            "referred": _exact(10, 565),
            "missed_fraud": _bounds(1, 5, 900, 1144),
            "benign_referred": _bounds(2, 7, 400, 505),
        },
        "candidate": {
            "referred": _exact(7, 1055),
            "missed_fraud": _bounds(3, 7, 60, 304),
            "benign_referred": _bounds(1, 6, 50, 155),
        },
        "change": {
            "referred": _exact(-3, 490),
            "missed_fraud": _exact(2, -840),
            "benign_referred": _exact(-1, -350),
        },
        "new_misses": _exact(3, 60),
        "removed_misses": _exact(1, 900),
    }
    assert report == expected
    _assert_plain_types(report, expected)
    assert payment_exposure(_table(*reversed(data["cells"]))) == expected


def test_one_sided_unknowns_keep_known_labels_and_direction():
    data = _table(
        _cell("unknown", "not_referred", "fraud", 2, 17),
        _cell("referred", "unknown", "benign", 3, 110),
    )
    report = payment_exposure(data)
    assert report["baseline_unknown"] == {"payments": 2, "usd_cents": 17}
    assert report["candidate_unknown"] == {"payments": 3, "usd_cents": 110}
    assert report["incomplete"] == {"payments": 5, "usd_cents": 127}
    assert report["unresolved"] == {"payments": 0, "usd_cents": 0}
    assert report["baseline"]["referred"] == _bounds(3, 5, 110, 127)
    assert report["candidate"]["referred"] == _bounds(0, 3, 0, 110)
    assert report["change"] == {
        "referred": _bounds(-5, 0, -127, 0),
        "missed_fraud": _bounds(0, 2, 0, 17),
        "benign_referred": _bounds(-3, 0, -110, 0),
    }
    assert report["new_misses"] == _bounds(0, 2, 0, 17)
    assert report["removed_misses"] == _exact(0, 0)


def test_one_cent_unresolved_switch_has_a_known_referral_change():
    report = payment_exposure(_table(_cell(label="unresolved")))
    assert report["total"] == {"payments": 1, "usd_cents": 1}
    assert report["change"] == {
        "referred": _exact(-1, -1),
        "missed_fraud": _bounds(0, 1, 0, 1),
        "benign_referred": _bounds(-1, 0, -1, 0),
    }
    assert report["new_misses"] == _bounds(0, 1, 0, 1)
    assert report["removed_misses"] == _exact(0, 0)


def test_two_unknown_decisions_are_independent_even_at_maximum_face_value():
    n = 10_000
    cents = n * MAX_CENTS
    report = payment_exposure(_table(_cell("unknown", "unknown", "unresolved", n, cents)))
    for key in ("total", "incomplete", "unresolved", "baseline_unknown", "candidate_unknown"):
        assert report[key] == {"payments": n, "usd_cents": cents}
    possible = _bounds(0, n, 0, cents)
    assert report["new_misses"] == report["removed_misses"] == possible
    for metric in ("referred", "missed_fraud", "benign_referred"):
        assert report["baseline"][metric] == report["candidate"][metric] == possible
        assert report["change"][metric] == _bounds(-n, n, -cents, cents)


def test_all_27_triples_and_combined_payment_limit_are_inclusive():
    decisions = ("unknown", "referred", "not_referred")
    labels = ("unresolved", "fraud", "benign")
    rows = [_cell(*triple) for triple in product(decisions, decisions, labels)]
    with pytest.raises(ValueError):
        payment_exposure(_table(*rows, _cell()))
    rows[-1].update(payments=9974, usd_cents=9974)
    assert payment_exposure(_table(*rows))["total"] == {"payments": 10_000, "usd_cents": 10_000}
    rows[-1].update(payments=9975, usd_cents=9975)
    with pytest.raises(ValueError):
        payment_exposure(_table(*rows))


def test_nonadjacent_duplicate_triples_rejected_even_with_different_amounts():
    data = _table(_cell(), _cell(label="benign"), _cell(payments=2, usd_cents=7))
    original = deepcopy(data)
    with pytest.raises(ValueError):
        payment_exposure(data)
    assert data == original


@pytest.mark.parametrize(
    "payments,cents",
    [(0, 0), (0, 1), (-1, 1), (1, -1), (1, 0), (3, 2), (2, 2 * MAX_CENTS + 1)],
)
def test_each_cell_must_be_feasible_even_if_grand_totals_are_valid(payments, cents):
    data = _table(
        _cell(label="benign", payments=4, usd_cents=50),
        _cell(payments=payments, usd_cents=cents),
    )
    with pytest.raises(ValueError):
        payment_exposure(data)


class _Integer(int):
    pass


class _String(str):
    pass


class _Cells(list):
    pass


@pytest.mark.parametrize("key", ["payments", "usd_cents"])
@pytest.mark.parametrize("bad", [True, False, 1.0, _Integer(1), "1", None])
def test_amounts_must_be_plain_integers(key, bad):
    with pytest.raises(ValueError):
        payment_exposure(_table(dict(_cell(), **{key: bad})))


@pytest.mark.parametrize("key", ["baseline", "candidate", "label"])
@pytest.mark.parametrize("bad", [None, True, [], {}, "", "UNKNOWN", "referred ", "fraud\n"])
def test_categories_require_exact_strings(key, bad):
    with pytest.raises(ValueError):
        payment_exposure(_table(dict(_cell(), **{key: bad})))


@pytest.mark.parametrize("key", ["schema", "baseline", "candidate", "label"])
def test_string_subclass_values_are_not_plain_strings(key):
    data = _table(_cell())
    obj = data if key == "schema" else data["cells"][0]
    obj[key] = _String(obj[key])
    with pytest.raises(ValueError):
        payment_exposure(data)


@pytest.mark.parametrize(
    "key", ["schema", "cells", "baseline", "candidate", "label", "payments", "usd_cents"]
)
def test_required_keys_must_be_present_and_plain_strings(key):
    data = _table(_cell())
    obj = data if key in data else data["cells"][0]
    value = obj.pop(key)
    with pytest.raises(ValueError):
        payment_exposure(data)
    obj[_String(key)] = value
    with pytest.raises(ValueError):
        payment_exposure(data)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [_cell()],
        OrderedDict(_table(_cell())),
        dict(_table(_cell()), schema="lure-payment-cells-v2"),
        dict(_table(_cell()), schema="lure-payment-exposure-v1"),
        dict(_table(_cell()), cells_sha256="0" * 64),
        dict(_table(), cells=None),
        dict(_table(), cells=(_cell(),)),
        dict(_table(), cells=_Cells([_cell()])),
        _table(),
        _table(None),
        _table([_cell()]),
        _table(OrderedDict(_cell())),
        _table(_cell(payments=10_001, usd_cents=10_001)),
        _table(dict(_cell(), id="a" * 32)),
        _table(dict(_cell(), baseline_label="fraud")),
        _table(_cell(baseline="unresolved")),
        _table(_cell(candidate="unresolved")),
        _table(_cell(label="unknown")),
    ],
)
def test_requires_exact_aggregate_schema(bad):
    with pytest.raises(ValueError):
        payment_exposure(bad)
