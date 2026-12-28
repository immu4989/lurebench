"""Recover sharp window bounds by forgetting the labels of tiny linked histories."""

from collections import defaultdict
from itertools import combinations_with_replacement, product
from math import ceil

import pytest

from lurebench.review_delay import review_delay


def _assignments(arrivals, deadlines, periods):
    # Tuple positions are case labels. Each case can close once, on or after
    # release, or stay open. Group only after scoring the linked assignment.
    choices = [(*range(max(0, a), periods), None) for a in arrivals]
    groups = defaultdict(set)
    for closures in product(*choices):
        linked = list(zip(deadlines, closures, strict=True))
        matured = [(d, c) for d, c in linked if 0 <= d < periods]
        scores = (
            sum(c is not None and c <= d for d, c in matured),
            sum(c is None or c > d for d, c in matured),
            sum(c is None and d < 0 for d, c in linked),
            sum(c is None and d < periods for d, c in linked),
        )
        groups[tuple(closures.count(t) for t in range(periods))].add(scores)
    return groups


def _bounds(values):
    return {"low": min(values), "high": max(values)}


def _check(arrivals, within, periods):
    deadlines = tuple(a + within for a in arrivals)
    opening = sum(a < 0 for a in arrivals)
    overdue = sum(d < 0 for d in deadlines)
    matured = sum(0 <= d < periods for d in deadlines)
    target = 7500
    for closed, scores in _assignments(arrivals, deadlines, periods).items():
        data = {
            "schema": "lure-review-window-counts-v1",
            "within": within,
            "target_bps": target,
            "opening_overdue": overdue,
            "opening_due": [deadlines.count(t) for t in range(within)],
            "periods": [{"arrived": arrivals.count(t), "closed": c} for t, c in enumerate(closed)],
        }
        on_time, missed, remaining, at_end = zip(*scores, strict=True)
        meets = {count * 10_000 >= target * matured for count in on_time}
        if not matured:
            status = "no_matured"
        elif all(meets):
            status = "met"
        elif any(meets):
            status = "indeterminate"
        else:
            status = "missed"
        assert review_delay(data) == {
            "schema": "lure-review-window-delay-v1",
            "periods": periods,
            "within": within,
            "target_bps": target,
            "opening": opening,
            "opening_overdue": overdue,
            "arrived": sum(a >= 0 for a in arrivals),
            "closed": sum(closed),
            "open": len(arrivals) - sum(closed),
            "matured": matured,
            "not_yet_due": sum(d >= periods for d in deadlines),
            "on_time": _bounds(on_time),
            "missed": _bounds(missed),
            "opening_overdue_remaining": _bounds(remaining),
            "overdue_at_end": _bounds(at_end),
            "required_on_time": ceil(target * matured / 10_000) if matured else None,
            "target_status": status,
        }, data


@pytest.mark.parametrize("periods", range(1, 4))
def test_every_small_window_history(periods):
    for within in range(periods + 2):
        # All earlier arrivals are equivalent to one due at -1. Include
        # every opening deadline bucket, even those beyond the last period.
        times = range(-within - 1, periods)
        for size in range(1, 5):
            for arrivals in combinations_with_replacement(times, size):
                if arrivals[0] < 0:
                    _check(arrivals, within, periods)


def test_legacy_empty_start_can_turn_an_uncertain_target_into_a_pass():
    data = {
        "schema": "lure-review-counts-v1",
        "within": 0,
        "target_bps": 7500,
        "periods": [{"arrived": 1, "closed": 1}, {"arrived": 1, "closed": 1}],
    }
    legacy = review_delay(data)
    assert legacy["on_time"] == {"low": 2, "high": 2}
    assert legacy["target_status"] == "met"

    # Close the old case then the first arrival late, or close each arrival
    # immediately. Either way exactly one case remains open and overdue.
    window = review_delay(
        dict(data, schema="lure-review-window-counts-v1", opening_overdue=1, opening_due=[])
    )
    assert window["matured"] == legacy["matured"] == 2
    assert window["on_time"] == window["missed"] == {"low": 0, "high": 2}
    assert window["target_status"] == "indeterminate"
    assert window["opening_overdue_remaining"] == {"low": 0, "high": 1}
    assert window["overdue_at_end"] == {"low": 1, "high": 1}
