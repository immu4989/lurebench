"""Recover joint bounds by splitting linked histories, then forgetting case identities."""

from collections import defaultdict
from itertools import combinations_with_replacement, product
from math import ceil

import pytest

from lurebench.review_rollover import review_rollover


def _project(history, start, stop, within):
    # Only cases still open on entry appear in the opening deadline buckets.
    opening = [a + within - start for a, c in history if a < start and (c is None or c >= start)]
    arrivals, closures = zip(*history, strict=True)
    rows = tuple((arrivals.count(t), closures.count(t)) for t in range(start, stop))
    if not opening and not any(a for a, _ in rows):
        return None  # Neither schema allows a window with no cases.
    return sum(d < 0 for d in opening), tuple(opening.count(t) for t in range(within)), rows


def _groups(split, end, within, max_cases):
    # Deadline -1 represents every inherited overdue case. Multisets retain
    # repeated cases but skip permutations of otherwise identical histories.
    cases = [(a, c) for a in range(-within - 1, end) for c in (*range(max(0, a), end), None)]
    groups = defaultdict(list)
    for size in range(1, max_cases + 1):
        for history in combinations_with_replacement(cases, size):
            left = _project(history, 0, split, within)
            right = _project(history, split, end, within)
            if left and right:
                groups[left, right].append(history)
    return groups


def _counts(key, target):
    overdue, due, rows = key
    counts = {
        "schema": "lure-review-counts-v1",
        "within": len(due),
        "target_bps": target,
        "periods": [{"arrived": a, "closed": c} for a, c in rows],
    }
    if overdue or any(due):
        counts.update(
            schema="lure-review-window-counts-v1", opening_overdue=overdue, opening_due=list(due)
        )
    return counts


def _pair(left, right, target):
    return {
        "schema": "lure-review-rollover-counts-v1",
        "left": _counts(left, target),
        "right": _counts(right, target),
    }


def _scores(history, within, end):
    matured = [(a + within, c) for a, c in history if 0 <= a + within < end]
    return (
        sum(c is not None and c <= d for d, c in matured),
        sum(c is None or c > d for d, c in matured),
        sum(c is None and a + within < end for a, c in history),
    )


def _bounds(values):
    return {"low": min(values), "high": max(values)}


def _expected(histories, split, end, within, target):
    # The exact fields can be read from any one linked witness. Score every
    # witness over the whole horizon, including closures ahead of the seam.
    history = histories[0]
    carried = [a for a, c in history if a < split and (c is None or c >= split)]
    matured = sum(0 <= a + within < end for a, _ in history)
    scores = [_scores(h, within, end) for h in histories]
    on_time, missed, overdue = zip(*scores, strict=True)
    meets = {count * 10_000 >= target * matured for count in on_time}
    if not matured:
        status = "no_matured"
    elif all(meets):
        status = "met"
    elif any(meets):
        status = "indeterminate"
    else:
        status = "missed"
    return {
        "schema": "lure-review-rollover-v1",
        "left_periods": split,
        "right_periods": end - split,
        "within": within,
        "target_bps": target,
        "opening": sum(a < 0 for a, _ in history),
        "arrived": sum(a >= 0 for a, _ in history),
        "closed": sum(c is not None for _, c in history),
        "open": sum(c is None for _, c in history),
        "carried": len(carried),
        "carried_overdue": sum(a + within < split for a in carried),
        "closed_ahead": sum(c is not None and c < split <= a + within < end for a, c in history),
        "matured": matured,
        "on_time": _bounds(on_time),
        "missed": _bounds(missed),
        "required_on_time": ceil(target * matured / 10_000) if matured else None,
        "target_status": status,
        "overdue_at_end": _bounds(overdue),
    }


@pytest.mark.parametrize(
    "split,end,max_cases,target",
    [(1, 2, 4, 10000), (1, 3, 3, 5000), (2, 3, 3, 6667), (2, 4, 3, 7500), (3, 4, 3, 6000)],
)
def test_sharp_marginals_for_every_small_pair(split, end, max_cases, target):
    for within in range(4):
        for (left, right), histories in _groups(split, end, within, max_cases).items():
            data = _pair(left, right, target)
            assert review_rollover(data) == _expected(histories, split, end, within, target), data


@pytest.mark.parametrize("within", range(4))
def test_reject_pairs_without_a_linked_witness(within):
    split = 2
    groups = _groups(split, end=3, within=within, max_cases=2)
    # Both sides have individual witnesses. With no new arrivals on the
    # right, every possible joint witness still has at most two cases.
    # Recombining reports tests both wrong totals and impossible survivors
    # (e.g. carrying a case that the first period was forced to close).
    lefts = {left for left, _ in groups}
    rights = {
        right for (_, right), histories in groups.items() if all(a < split for a, _ in histories[0])
    }
    for left, right in product(lefts, rights):
        if (left, right) not in groups:
            with pytest.raises(ValueError):
                review_rollover(_pair(left, right, 7500))
