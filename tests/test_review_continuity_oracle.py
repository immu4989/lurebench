"""Enumerate every full outage and match individual cases to recovery slots."""

from itertools import product
from random import Random

import pytest

from lurebench.review_continuity import review_continuity
from lurebench.review_plan import plan_review


def _fits(arrivals, within, capacity, resume):
    # Every slot before recovery is gone. Consume each later slot at most
    # once, discarding idle slots that precede the next case's release.
    slots = (t for t in range(resume, len(capacity)) for _ in range(capacity[t]))
    for arrival in arrivals:
        closed = next((t for t in slots if t >= arrival), None)
        if closed is None or closed > arrival + within:
            return False
    return True


def _profile(arrivals, within, schedule, capacity):
    maxima = []
    for start in range(len(schedule)):
        # Only the oldest cases actually closed by the original plan are
        # gone. Keep every other arrival, including those during the outage.
        closed = sum(step["closed"] for step in schedule[:start])
        remaining = arrivals[closed:]
        successes = [
            length
            for length in range(1, len(schedule) - start + 1)
            if _fits(remaining, within, capacity, start + length)
        ]
        maxima.append(max(successes, default=0))
    return {
        "max_outage": maxima,
        "critical_starts": [i for i, limit in enumerate(maxima) if limit == 0],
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
    schedule = plan["schedule"]
    arrivals = [i for i, count in enumerate(counts) for _ in range(count)]
    authorized = [b + s for b, s in zip(base, standby, strict=True)]
    # With all slots available from period zero, check the baseline too.
    assert plan["feasible"] is _fits(arrivals, within, authorized, 0), data
    committed = surge = None
    if plan["feasible"]:
        booked = [b + step["added"] for b, step in zip(base, schedule, strict=True)]
        committed = _profile(arrivals, within, schedule, booked)
        surge = _profile(arrivals, within, schedule, authorized)

    result = review_continuity(data)
    assert result == {
        "schema": "lure-review-continuity-v1",
        "periods": len(counts),
        "within": within,
        "arrived": len(arrivals),
        "feasible": plan["feasible"],
        "minimum_added": plan["minimum_added"],
        "bottleneck": plan["bottleneck"],
        "committed": committed,
        "surge": surge,
    }, data
    for mode in ("committed", "surge"):
        if result[mode] is not None:
            for values in result[mode].values():
                assert all(type(v) is int for v in values), data


@pytest.mark.parametrize("periods", range(1, 4))
def test_every_small_scenario_and_outage(periods):
    # Include two-unit batches and capacities through two periods, then binary triples.
    values = range(3 if periods <= 2 else 2)
    capacities = list(product(values, repeat=periods))
    for within in range(periods):
        for prefix in product(values, repeat=periods - within):
            if not any(prefix):
                continue
            counts = prefix + (0,) * within
            for base, standby in product(capacities, repeat=2):
                _check(within, counts, base, standby)


def test_seeded_batches_at_every_deadline():
    rng = Random(1702)
    for periods in range(3, 9):
        for within in range(periods):
            for _ in range(16):
                arrivals = rng.choices(range(periods - within), k=rng.randint(1, 9))
                counts = [arrivals.count(i) for i in range(periods)]
                base = rng.choices((0, 0, 1, 2, 3), k=periods)
                standby = rng.choices((0, 0, 1, 2), k=periods)
                _check(within, counts, base, standby)
