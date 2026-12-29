"""Exhaust legal price allocations and whole-payment review subsets of tiny cells."""

from itertools import chain, combinations, product

import pytest

from lurebench.payment_review import payment_review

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


def _width(cell):
    """Complete a payment once for both policies, then compare their misses."""
    changes = []
    for baseline, candidate, label in product(DECISIONS[:2], DECISIONS[:2], LABELS[:2]):
        if (cell["baseline"] not in (baseline, "unknown")
                or cell["candidate"] not in (candidate, "unknown")
                or cell["label"] not in (label, "unresolved")):
            continue
        before = label == "fraud" and baseline == "not_referred"
        after = label == "fraud" and candidate == "not_referred"
        changes.append(after - before)
    return max(changes) - min(changes)


def _splits(n, total):
    """Try every first price that lets the other n-1 prices stay in bounds."""
    if n == 1:
        yield (total,)
        return
    low = max(1, total - (n - 1) * MAX_CENTS)
    high = min(MAX_CENTS, total - (n - 1))
    for first in range(low, high + 1):
        for rest in _splits(n - 1, total - first):
            yield (first, *rest)


def _best(rewards):
    # Index by subset size. Tied rewards still belong to distinct payments.
    return [max(map(sum, combinations(rewards, k))) for k in range(len(rewards) + 1)]


def _oracle(cells):
    widths = [_width(cell) for cell in cells for _ in range(cell["payments"])]
    informative = sum(w > 0 for w in widths)
    counts = _best(widths)
    # Optimize AFTER seeing each split, then bound those optima across splits.
    optima = []
    for parts in product(*(_splits(c["payments"], c["usd_cents"]) for c in cells)):
        prices = chain.from_iterable(parts)
        optima.append(_best([w * p for w, p in zip(widths, prices, strict=True)]))
    total = counts[-1]
    cents = optima[0][-1]
    for budget in (*range(len(widths) + 2), 10_000):
        selected = min(budget, informative)
        count = counts[selected]
        values = [best[selected] for best in optima]
        yield {
            "schema": "lure-payment-review-v1",
            "basis": "cells",
            "budget": budget,
            "informative": informative,
            "selected": selected,
            "initial_width": {"payments": total, "usd_cents": cents},
            "best_reduction": {
                "payments": {"low": count, "high": count},
                "usd_cents": {"low": min(values), "high": max(values)},
            },
            "remaining_width": {
                "payments": {"low": total - count, "high": total - count},
                "usd_cents": {"low": cents - max(values), "high": cents - min(values)},
            },
        }


def _assert_types(actual, expected):
    # Dict equality alone accepts booleans and integral floats as counts or cents.
    assert type(actual) is type(expected)
    if isinstance(expected, dict):
        for key in expected:
            _assert_types(actual[key], expected[key])


def _check(*cells):
    data = {"schema": "lure-payment-cells-v1", "cells": list(cells)}
    for expected in _oracle(cells):
        report = payment_review(data, expected["budget"])
        assert report == expected, (cells, expected["budget"])
        _assert_types(report, expected)


@pytest.mark.parametrize("state", STATES)
def test_every_state_at_and_near_both_price_limits(state):
    _check(_cell(*state, 1, MAX_CENTS))
    for total in (3, 7, 3 * MAX_CENTS - 4, 3 * MAX_CENTS):
        _check(_cell(*state, 3, total))


@pytest.mark.parametrize("first,second", tuple(combinations(STATES, 2)))
def test_every_pair_of_distinct_cells_with_independent_splits(first, second):
    _check(_cell(*first, 2, 7), _cell(*second, 2, 5))


def test_ties_and_changing_rank_across_three_independent_splits():
    # A two-cent payment with width two ties a four-cent payment with width one.
    cells = (
        _cell("unknown", "unknown", "unresolved", 3, 6),
        _cell("referred", "not_referred", "unresolved", 2, 8),
        _cell("not_referred", "unknown", "fraud", 2, 5),
    )
    _check(*cells)
    _check(*reversed(cells))


def test_competing_near_cap_splits_and_doubled_half_cap_price():
    _check(
        _cell("unknown", "referred", "fraud", 3, 3 * MAX_CENTS - 3),
        _cell("referred", "unknown", "unresolved", 2, 2 * MAX_CENTS - 4),
        _cell("unknown", "unknown", "fraud", 1, MAX_CENTS // 2 - 1),
    )


def test_count_and_value_optima_require_different_reviews():
    # At K=1 the first row wins on count, the second on cents. The last row
    # is incomplete but can never change the difference between the policies.
    _check(
        _cell("unknown", "unknown", "fraud", 1, 1),
        _cell("not_referred", "referred", "unresolved", 1, 13),
        _cell("not_referred", "not_referred", "unresolved", 1, MAX_CENTS),
    )
