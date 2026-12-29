"""Finite shape and joint-attainment checks for the burden greedy ordering."""

from collections import defaultdict
from itertools import pairwise, product

import pytest

from lurebench.payment_burden import payment_burden

DECISIONS = ("not_referred", "referred", "unknown")
LABELS = ("benign", "fraud", "unresolved")


def _cell(baseline, candidate, label, cents, payments=1):
    return {
        "baseline": baseline,
        "candidate": candidate,
        "label": label,
        "payments": payments,
        "usd_cents": cents,
    }


def _changes(cell):
    """Possible (misses, benign referrals) deltas, using one label for both policies."""
    before, after = cell["baseline"], cell["candidate"]
    old = DECISIONS[:2] if before == "unknown" else (before,)
    new = DECISIONS[:2] if after == "unknown" else (after,)
    for baseline, candidate in product(old, new):
        if cell["label"] != "benign":
            yield (candidate == "not_referred") - (baseline == "not_referred"), 0
        if cell["label"] != "fraud":
            yield 0, (candidate == "referred") - (baseline == "referred")


@pytest.mark.parametrize("baseline,candidate,label", tuple(product(DECISIONS, DECISIONS, LABELS)))
def test_single_payment_has_contiguous_misses_and_ordered_unit_slopes(baseline, candidate, label):
    frontier = defaultdict(set)
    for missed, benign in _changes(_cell(baseline, candidate, label, 1)):
        frontier[missed].add(benign)

    targets = sorted(frontier)
    assert targets == list(range(targets[0], targets[-1] + 1))
    for extreme in (min, max):
        values = [extreme(frontier[k]) for k in targets]
        slopes = [right - left for left, right in pairwise(values)]
        assert set(slopes) <= {-1, 0, 1}
        assert slopes == sorted(slopes, reverse=extreme is max)


def _contributions(cell):
    total = cell["usd_cents"]
    if cell["payments"] == 1:
        return {(x, y, total * y) for x, y in _changes(cell)}

    # Only tiny two-payment cells here. Swapping prices just swaps the two completions.
    assert cell["payments"] == 2
    return {
        (x + u, y + v, price * y + (total - price) * v)
        for (x, y), (u, v) in product(_changes(cell), repeat=2)
        for price in range(1, total // 2 + 1)
    }


@pytest.mark.parametrize(
    "cells",
    [
        [
            _cell("unknown", "unknown", "unresolved", 17),
            _cell("unknown", "unknown", "fraud", 23),
            _cell("referred", "not_referred", "unresolved", 9),
            _cell("not_referred", "referred", "unresolved", 2),
        ],
        [
            _cell("unknown", "unknown", "unresolved", 7, payments=2),
            _cell("unknown", "not_referred", "unresolved", 19),
            _cell("unknown", "referred", "unresolved", 3),
            _cell("not_referred", "unknown", "benign", 11),
        ],
    ],
    ids=["flat-and-opposing-steps", "split-and-one-sided-steps"],
)
def test_each_count_and_value_endpoint_has_a_common_witness(cells):
    attainable = defaultdict(set)
    for world in product(*map(_contributions, cells)):
        missed, count, cents = map(sum, zip(*world, strict=True))
        attainable[missed].add((count, cents))

    data = {"schema": "lure-payment-cells-v1", "cells": cells}
    for k, pairs in attainable.items():
        bounds = payment_burden(data, k)["benign_referred"]
        counts, values = zip(*pairs, strict=True)
        for side, extreme in (("low", min), ("high", max)):
            # Independent coordinate extrema need not coincide in general.
            endpoint = extreme(counts), extreme(values)
            assert endpoint in pairs, (k, side)
            assert (bounds["payments"][side], bounds["usd_cents"][side]) == endpoint, (k, side)
