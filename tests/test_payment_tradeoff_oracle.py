"""Exhaust paired completions and integer face-value splits of small payment cells."""

from itertools import chain, combinations, product

import pytest

from lurebench.payment_tradeoff import payment_tradeoff

DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
STATES = tuple(product(DECISIONS, DECISIONS, LABELS))
MAX_CENTS = 100_000_000_000


def _cell(baseline, candidate, label, payments, cents):
    return {
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
        "payments": payments,
        "usd_cents": cents,
    }


def _splits(payments, total):
    """Leave enough cents, and enough room below the cap, for every remaining payment."""
    if payments == 1:
        yield (total,)
        return
    remaining = payments - 1
    low = max(1, total - remaining * MAX_CENTS)
    high = min(MAX_CENTS, total - remaining)
    for first in range(low, high + 1):
        for rest in _splits(remaining, total - first):
            yield (first, *rest)


def _cell_worlds(cell):
    baseline, candidate, label = cell["baseline"], cell["candidate"], cell["label"]
    states = tuple(product(
        DECISIONS[:2] if baseline == "unknown" else (baseline,),
        DECISIONS[:2] if candidate == "unknown" else (candidate,),
        LABELS[:2] if label == "unresolved" else (label,),
    ))
    for split in _splits(cell["payments"], cell["usd_cents"]):
        for rows in product(states, repeat=cell["payments"]):
            yield tuple((*row, cents) for row, cents in zip(rows, split, strict=True))


def _misses(world, policy):
    values = [row[3] for row in world if row[2] == "fraud" and row[policy] == "not_referred"]
    return len(values), sum(values)


def _outcomes(cells):
    outcomes = set()
    for parts in product(*(_cell_worlds(cell) for cell in cells)):
        world = tuple(chain.from_iterable(parts))
        before, before_cents = _misses(world, 0)
        after, after_cents = _misses(world, 1)
        outcomes.add((after - before, after_cents - before_cents))
    return outcomes


def _check(*cells):
    data = {"schema": "lure-payment-cells-v1", "cells": list(cells)}
    outcomes = _outcomes(cells)
    assert outcomes
    flags = {
        "fewer_misses_more_value_possible": any(k < 0 and v > 0 for k, v in outcomes),
        "more_misses_less_value_possible": any(k > 0 and v < 0 for k, v in outcomes),
        "same_misses_different_value_possible": any(k == 0 and v != 0 for k, v in outcomes),
    }
    n = sum(cell["payments"] for cell in cells)
    # Include impossible targets on both sides; even those must retain the global flags.
    for target in range(-n - 1, n + 2):
        values = [v for k, v in outcomes if k == target]
        report = payment_tradeoff(data, target)
        assert report == {
            "schema": "lure-payment-tradeoff-v1",
            "basis": "cells",
            "missed_change": target,
            "feasible": bool(values),
            "usd_cents": {"low": min(values), "high": max(values)} if values else None,
            **flags,
        }, (cells, target)
        assert type(report["missed_change"]) is int
        assert report["feasible"] is bool(values)
        for key, expected in flags.items():
            assert report[key] is expected
        if values:
            assert all(type(value) is int for value in report["usd_cents"].values())


@pytest.mark.parametrize("state", STATES)
def test_single_and_repeated_payments_in_every_state(state):
    _check(_cell(*state, 1, MAX_CENTS))
    # Three one-cent payments cannot reverse the signs. A 4+1+1 split can.
    for total in (3, 5, 6, 3 * MAX_CENTS - 2, 3 * MAX_CENTS):
        _check(_cell(*state, 3, total))


@pytest.mark.parametrize("first,second", tuple(combinations(STATES, 2)))
def test_every_pair_of_distinct_cells_with_independent_splits(first, second):
    _check(_cell(*first, 2, 4), _cell(*second, 2, 5))


@pytest.mark.parametrize("label", ("fraud", "unresolved"))
def test_opposing_one_sided_unknowns_near_the_per_payment_cap(label):
    new = _cell("unknown", "not_referred", label, 2, 2 * MAX_CENTS - 1)
    removed = _cell("not_referred", "unknown", label, 2, 2 * MAX_CENTS - 3)
    _check(new, removed)
    _check(removed, new)


def test_large_bidirectional_payments_and_small_fixed_misses():
    _check(
        _cell("unknown", "unknown", "unresolved", 2, 2 * MAX_CENTS - 2),
        _cell("referred", "not_referred", "fraud", 3, 5),
    )
