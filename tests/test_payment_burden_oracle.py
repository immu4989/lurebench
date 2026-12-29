"""Exhaust joint payment worlds before conditioning benign referrals on missed fraud."""

from collections import defaultdict
from itertools import chain, combinations, product

import pytest

from lurebench.payment_burden import payment_burden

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


def _splits(n, total):
    # Try all ordered prices. Tiny surpluses above the floor or deficits below
    # the ceiling keep this Cartesian product small even for huge totals.
    low = max(1, total - (n - 1) * MAX_CENTS)
    high = min(MAX_CENTS, total - (n - 1))
    for prices in product(range(low, high + 1), repeat=n):
        if sum(prices) == total:
            yield prices


def _worlds(cell):
    # Two independent decisions, but just one label per payment for both policies.
    states = [
        (old, new, label)
        for old, new, label in product(DECISIONS[:2], DECISIONS[:2], LABELS[:2])
        if cell["baseline"] in (old, "unknown")
        and cell["candidate"] in (new, "unknown")
        and cell["label"] in (label, "unresolved")
    ]
    for prices in _splits(cell["payments"], cell["usd_cents"]):
        for rows in product(states, repeat=cell["payments"]):
            yield tuple((*row, price) for row, price in zip(rows, prices, strict=True))


def _score(world, policy):
    missed = referred = cents = 0
    for row in world:
        if row[2] == "fraud":
            missed += row[policy] == "not_referred"
        elif row[policy] == "referred":
            referred += 1
            cents += row[3]
    return missed, referred, cents


def _outcomes(cells):
    by_change = defaultdict(set)
    for parts in product(*map(_worlds, cells)):
        world = tuple(chain.from_iterable(parts))
        old_misses, old_count, old_value = _score(world, 0)
        new_misses, new_count, new_value = _score(world, 1)
        by_change[new_misses - old_misses].add((new_count - old_count, new_value - old_value))
    return by_change


def _check(*cells):
    data = {"schema": "lure-payment-cells-v1", "cells": list(cells)}
    outcomes = _outcomes(cells)
    assert outcomes
    n = sum(cell["payments"] for cell in cells)
    # Include impossible targets on both sides, even if all payments can switch.
    for target in range(-n - 1, n + 2):
        pairs = outcomes.get(target)
        expected = None
        if pairs:
            counts, values = zip(*pairs, strict=True)
            expected = {
                "payments": {"low": min(counts), "high": max(counts)},
                "usd_cents": {"low": min(values), "high": max(values)},
            }
        report = payment_burden(data, target)
        assert report == {
            "schema": "lure-payment-burden-v1",
            "basis": "cells",
            "missed_change": target,
            "feasible": bool(pairs),
            "benign_referred": expected,
        }, (cells, target)
        assert report["feasible"] is bool(pairs)
        assert type(report["missed_change"]) is int
        if pairs:
            for bounds in report["benign_referred"].values():
                assert all(type(value) is int for value in bounds.values())
    return outcomes


@pytest.mark.parametrize("state", STATES)
def test_every_state_single_and_merged_at_both_price_limits(state):
    _check(_cell(*state, 1, MAX_CENTS))
    for total in (3, 9, 3 * MAX_CENTS - 3, 3 * MAX_CENTS):
        _check(_cell(*state, 3, total))


@pytest.mark.parametrize("first,second", tuple(combinations(STATES, 2)))
def test_every_distinct_pair_with_independent_splits(first, second):
    _check(_cell(*first, 2, 4), _cell(*second, 2, 5))


def test_zero_net_benign_count_can_move_face_value_in_either_direction():
    outcomes = _check(
        _cell("not_referred", "referred", "unresolved", 2, 11),
        _cell("referred", "not_referred", "benign", 1, 6),
    )
    # Exactly one of the two new referrals is benign; its price can be 1..10.
    assert outcomes[-1] == {(0, cents) for cents in range(-5, 5)}


def test_burden_extrema_need_not_use_missed_value_extrema():
    outcomes = _check(
        _cell("unknown", "unknown", "unresolved", 2, 12),
        _cell("referred", "unknown", "fraud", 1, 6),
    )
    # At +1 miss, opposite fraud switches at 1 and 11 can shift missed cents
    # away from 6. Both burden extremes instead need BOTH switches to be benign.
    assert {(-2, -12), (2, 12)} <= outcomes[1]


def test_competing_one_sided_switches_and_expensive_bidirectional_payments():
    cells = (
        _cell("unknown", "unknown", "unresolved", 2, 2 * MAX_CENTS - 2),
        _cell("referred", "unknown", "unresolved", 2, 7),
        _cell("unknown", "referred", "unresolved", 1, MAX_CENTS - 1),
        _cell("not_referred", "referred", "fraud", 1, 1),
    )
    _check(*cells)
    _check(*reversed(cells))
