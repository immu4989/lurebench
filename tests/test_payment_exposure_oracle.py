"""Exhaust small synthetic portfolios, before aggregating payments into cells.

Each completed portfolio gives two sets of referrals and one shared set of
fraud labels. Take extrema only after scoring the whole portfolio, including
its paired differences. Only the public calculator sees the compact table.
"""

from itertools import product

import pytest

from lurebench.payment_exposure import payment_exposure

DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
STATES = tuple(product(DECISIONS, DECISIONS, LABELS))
METRICS = ("referred", "missed_fraud", "benign_referred")
UNITS = ("payments", "usd_cents")
MAX_CENTS = 100_000_000_000


def _table(rows):
    grouped = {}
    for baseline, candidate, label, cents in rows:
        grouped.setdefault((baseline, candidate, label), []).append(cents)
    return {
        "schema": "lure-payment-cells-v1",
        "cells": [
            {
                "baseline": baseline, "candidate": candidate, "label": label,
                "payments": len(values), "usd_cents": sum(values),
            }
            for (baseline, candidate, label), values in grouped.items()
        ],
    }


def _completions(baseline, candidate, label, cents):
    return product(
        DECISIONS[:2] if baseline == "unknown" else (baseline,),
        DECISIONS[:2] if candidate == "unknown" else (candidate,),
        LABELS[:2] if label == "unresolved" else (label,),
        (cents,),
    )


def _amount(rows, members):
    return {"payments": len(members), "usd_cents": sum(rows[i][3] for i in members)}


def _members(rows, column, value):
    return {i for i, row in enumerate(rows) if row[column] == value}


def _score(world):
    fraud = _members(world, 2, "fraud")
    baseline = _members(world, 0, "referred")
    candidate = _members(world, 1, "referred")

    def policy(referred):
        return {
            "referred": _amount(world, referred),
            "missed_fraud": _amount(world, fraud - referred),
            "benign_referred": _amount(world, referred - fraud),
        }

    left, right = policy(baseline), policy(candidate)
    return {
        "baseline": left,
        "candidate": right,
        "change": {
            metric: {unit: right[metric][unit] - left[metric][unit] for unit in UNITS}
            for metric in METRICS
        },
        "new_misses": _amount(world, fraud & (baseline - candidate)),
        "removed_misses": _amount(world, fraud & (candidate - baseline)),
    }


def _marginal(amounts):
    result = {}
    for unit in UNITS:
        values = [amount[unit] for amount in amounts]
        result[unit] = {"low": min(values), "high": max(values)}
    return result


def _oracle(rows):
    worlds = product(*(_completions(*row) for row in rows))
    scores = [_score(world) for world in worlds]
    expected = {
        "schema": "lure-payment-exposure-v1",
        "total": _amount(rows, range(len(rows))),
        "incomplete": _amount(rows, _members(rows, 2, "unresolved")
                              | _members(rows, 0, "unknown") | _members(rows, 1, "unknown")),
        "unresolved": _amount(rows, _members(rows, 2, "unresolved")),
        "baseline_unknown": _amount(rows, _members(rows, 0, "unknown")),
        "candidate_unknown": _amount(rows, _members(rows, 1, "unknown")),
        "new_misses": _marginal([score["new_misses"] for score in scores]),
        "removed_misses": _marginal([score["removed_misses"] for score in scores]),
    }
    for section in ("baseline", "candidate", "change"):
        expected[section] = {
            metric: _marginal([score[section][metric] for score in scores])
            for metric in METRICS
        }
    return expected


def _assert_types(actual, expected):
    # Equality alone would accept booleans and integral floats as counts or cents.
    assert type(actual) is type(expected)
    if isinstance(expected, dict):
        for key in expected:
            _assert_types(actual[key], expected[key])


def _check(*rows):
    expected = _oracle(rows)
    report = payment_exposure(_table(rows))
    assert report == expected, rows
    _assert_types(report, expected)

    # Positive weights bound each unsigned marginal, but not a signed change.
    weights = [row[3] for row in rows]
    for interval in (*report["baseline"].values(), *report["candidate"].values(),
                     report["new_misses"], report["removed_misses"]):
        for end in ("low", "high"):
            count = interval["payments"][end]
            assert min(weights) * count <= interval["usd_cents"][end] <= max(weights) * count
    return report


@pytest.mark.parametrize("first", STATES)
def test_every_single_payment_and_ordered_pair(first):
    # All 27 states and 729 ordered pairs, including pairs compacted into one cell.
    _check((*first, 37))
    for second in STATES:
        _check((*first, 1), (*second, MAX_CENTS))


def test_shared_unresolved_labels_cancel_despite_wide_policy_ranges():
    report = _check(
        ("referred", "referred", "unresolved", 13),
        ("not_referred", "not_referred", "unresolved", 29),
    )
    for metric in ("missed_fraud", "benign_referred"):
        assert report["baseline"][metric]["payments"] == {"low": 0, "high": 1}
        for unit in UNITS:
            assert report["change"][metric][unit] == {"low": 0, "high": 0}


def test_independent_unknown_decisions_have_incompatible_marginal_highs():
    row = ("unknown", "unknown", "fraud", 71)
    report = _check(row)
    directions = ("new_misses", "removed_misses")
    scores = [_score((completion,)) for completion in _completions(*row)]
    for unit, weight in zip(UNITS, (1, 71), strict=True):
        attainable = {tuple(score[key][unit] for key in directions) for score in scores}
        assert attainable == {(0, 0), (weight, 0), (0, weight)}
        assert tuple(report[key][unit]["high"] for key in directions) not in attainable
        assert report["change"]["missed_fraud"][unit] == {"low": -weight, "high": weight}


def test_mixed_portfolio_with_repeated_partial_cell_and_opposing_switches():
    report = _check(
        ("unknown", "unknown", "unresolved", 17),
        ("unknown", "not_referred", "fraud", 31),
        ("not_referred", "referred", "unresolved", 13),
        ("unknown", "unknown", "unresolved", 4),
        ("referred", "not_referred", "fraud", 2),
    )
    assert report["change"]["missed_fraud"] == {
        "payments": {"low": -2, "high": 4},
        "usd_cents": {"low": -32, "high": 54},
    }


@pytest.mark.parametrize("new_values,count_delta,cents_delta", [
    ((MAX_CENTS,), 0, 0),
    ((MAX_CENTS - 1,), 0, -1),
    ((1, MAX_CENTS - 1), 1, 0),
    ((1, MAX_CENTS - 2), 1, -1),
])
def test_gross_switches_survive_count_or_cent_cancellation(new_values, count_delta, cents_delta):
    report = _check(
        *(("referred", "not_referred", "fraud", cents) for cents in new_values),
        ("not_referred", "referred", "fraud", MAX_CENTS),
    )
    assert report["new_misses"]["payments"]["low"] == len(new_values)
    assert report["removed_misses"]["payments"]["low"] == 1
    for unit, delta in zip(UNITS, (count_delta, cents_delta), strict=True):
        assert report["change"]["missed_fraud"][unit] == {"low": delta, "high": delta}
        assert report["change"]["referred"][unit] == {"low": -delta, "high": -delta}
