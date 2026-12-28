"""Replay every small burst with a FIFO queue of individual case deadlines."""

from itertools import combinations_with_replacement, product

import pytest

from lurebench.review_headroom import review_headroom
from lurebench.review_plan import plan_review


def _first_miss(within, counts, slots, extra=()):
    pending = []
    for t, count in enumerate(counts):
        pending.extend([t + within] * (count + extra.count(t)))
        del pending[: slots[t]]
        if pending and pending[0] <= t:
            return t
    return None


def _profile(within, counts, closed, capacity):
    eligible = range(len(counts) - within)
    limits = [None] * len(eligible)
    deadlines = [None] * len(eligible)
    guaranteed = None
    # A sorted multiset of arrival periods represents each distribution once.
    # One more case than all spare slots must fail, even ignoring deadlines.
    spare = sum(capacity) - sum(counts)
    for total in range(1, spare + 2):
        for extra in combinations_with_replacement(eligible, total):
            start = extra[0]
            slots = closed[:start] + capacity[start:]
            miss = _first_miss(within, counts, slots, extra)
            if miss is None:
                continue
            if guaranteed is None:
                guaranteed = total - 1
            if start == extra[-1] and limits[start] is None:
                limits[start] = total - 1
                deadlines[start] = miss
        if None not in limits:
            break

    # The first unsafe total across *all* distributions must also be attainable
    # by putting the entire burst in a single weakest period.
    assert guaranteed == min(limits), (within, counts, closed, capacity)
    return {
        "extra_by_period": limits,
        "binding_deadline": deadlines,
        "guaranteed_extra": guaranteed,
        "weakest_periods": [i for i in eligible if limits[i] == guaranteed],
    }


def _check(within, counts, base, standby):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [
            {"arrived": a, "base": b, "standby": s}
            for a, b, s in zip(counts, base, standby, strict=True)
        ],
    }
    plan = plan_review(data)
    authorized = [b + s for b, s in zip(base, standby, strict=True)]
    feasible = _first_miss(within, counts, authorized) is None
    assert plan["feasible"] is feasible, data
    committed = surge = minimum = None
    if feasible:
        closed = [step["closed"] for step in plan["schedule"]]
        added = [step["added"] for step in plan["schedule"]]
        minimum = sum(added)
        booked = [b + a for b, a in zip(base, added, strict=True)]
        committed = _profile(within, counts, closed, booked)
        surge = _profile(within, counts, closed, authorized)

    result = review_headroom(data)
    assert result == {
        "schema": "lure-review-headroom-v1",
        "periods": len(counts),
        "within": within,
        "arrived": sum(counts),
        "feasible": feasible,
        "minimum_added": minimum,
        "bottleneck": None if feasible else plan["bottleneck"],
        "committed": committed,
        "surge": surge,
    }, data
    assert result["feasible"] is feasible, data
    if feasible:
        for mode in ("committed", "surge"):
            profile = result[mode]
            assert type(profile["guaranteed_extra"]) is int, data
            for key in ("extra_by_period", "binding_deadline", "weakest_periods"):
                assert all(type(v) is int for v in profile[key]), data


@pytest.mark.parametrize("periods", range(1, 5))
def test_every_small_scenario_and_burst(periods):
    # All triples in {0, 1, 2} through two periods, then all binary triples.
    values = range(3 if periods <= 2 else 2)
    capacities = list(product(values, repeat=periods))
    for within in range(periods):
        for prefix in product(values, repeat=periods - within):
            if not any(prefix):
                continue
            counts = prefix + (0,) * within
            for base, standby in product(capacities, repeat=2):
                _check(within, counts, base, standby)


@pytest.mark.parametrize(
    "within, counts, base, standby",
    [
        # A burst at zero can displace a later batch past its own deadline.
        (1, (2, 2, 0), (2, 2, 1), (0, 0, 2)),
        # An early standby slot cannot clear work in anticipation of a later burst.
        (2, (2, 1, 2, 0, 0), (0, 1, 1, 2, 1), (2, 0, 0, 2, 0)),
        # Several eligible periods can share a positive guaranteed total.
        (2, (1, 0, 1, 0, 0), (2, 1, 1, 1, 2), (0, 1, 0, 1, 0)),
    ],
)
def test_multi_case_bursts(within, counts, base, standby):
    _check(within, counts, base, standby)
