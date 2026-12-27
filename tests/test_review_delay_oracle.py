"""Check sharp bounds by scoring linked cases before discarding their links."""

from collections import defaultdict
from itertools import combinations_with_replacement
from math import ceil

import pytest

from lurebench.review_delay import review_delay


def _counts(rows, within):
    return {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": 7500,
        "periods": [{"arrived": a, "closed": c} for a, c in rows],
    }


def _histories_by_counts(periods):
    cases = [(i, j) for i in range(periods) for j in (*range(i, periods), None)]
    groups = defaultdict(list)
    # Case names cannot affect counts or deadlines. Multisets retain repeated
    # cases but avoid generating every permutation of the same history.
    for size in range(1, 5):
        for history in combinations_with_replacement(cases, size):
            arrivals, closures = zip(*history, strict=True)
            rows = tuple((arrivals.count(i), closures.count(i)) for i in range(periods))
            groups[rows].append(history)
    return groups


@pytest.mark.parametrize("periods", range(1, 5))
def test_sharp_bounds_for_every_small_history(periods):
    for rows, histories in _histories_by_counts(periods).items():
        for within in range(periods + 1):
            scores = set()
            for history in histories:
                due = [(i, j) for i, j in history if i + within < periods]
                scores.add(sum(j is not None and j <= i + within for i, j in due))

            matured = sum(a for a, _ in rows[: periods - within])
            low, high = min(scores), max(scores)
            data = _counts(rows, within)
            result = review_delay(data)
            assert result["matured"] == matured, data
            assert result["on_time"] == {"low": low, "high": high}, data
            assert result["missed"] == {"low": matured - high, "high": matured - low}, data
            assert result["required_on_time"] == (ceil(0.75 * matured) if matured else None), data
            meets = {4 * score >= 3 * matured for score in scores}
            if not matured:
                status = "no_matured"
            elif all(meets):
                status = "met"
            elif any(meets):
                status = "indeterminate"
            else:
                status = "missed"
            assert result["target_status"] == status, data


def test_recent_closure_does_not_create_a_matured_case():
    result = review_delay(_counts([(0, 0), (1, 1)], within=1))
    assert result["matured"] == 0
    assert result["not_yet_due"] == 1
    assert result["on_time"] == {"low": 0, "high": 0}
    assert result["required_on_time"] is None
    assert result["target_status"] == "no_matured"


def test_same_period_deadline_includes_closures_and_counts_open_cases_as_missed():
    result = review_delay(_counts([(2, 1)], within=0))
    assert result["on_time"] == {"low": 1, "high": 1}
    assert result["missed"] == {"low": 1, "high": 1}
    assert result["target_status"] == "missed"


def test_fifo_is_neither_extreme():
    # For arrivals (0, 0, 1, 1), FIFO close times (1, 2, 2, 3) score two.
    # (2, 2, 1, 3) scores one and (1, 3, 2, 2) scores three.
    result = review_delay(_counts([(2, 0), (2, 1), (0, 2), (0, 1)], within=1))
    assert result["on_time"] == {"low": 1, "high": 3}
    assert result["required_on_time"] == 3
    assert result["target_status"] == "indeterminate"
