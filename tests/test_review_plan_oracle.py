"""Price every legal assignment of tiny synthetic cases to closing periods."""

from itertools import product
from random import Random

import pytest

from lurebench.review_plan import plan_review


def _minimum(arrivals, base, standby, within):
    # Each individual case can close anywhere in its inclusive window. Try
    # even non-FIFO assignments: exchanging inverted closes preserves both
    # windows (deadlines follow arrivals) and the load in every period.
    windows = [range(i, i + within + 1) for i in arrivals]
    best = None
    for assignment in product(*windows):
        cost = 0
        for i, free in enumerate(base):
            extra = max(0, assignment.count(i) - free)
            if extra > standby[i]:
                break
            cost += extra
        else:
            if best is None or cost < best:
                best = cost
    return best


def _check(within, counts, base, standby):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [
            {"arrived": a, "base": b, "standby": s}
            for a, b, s in zip(counts, base, standby, strict=True)
        ],
    }
    arrivals = [i for i, count in enumerate(counts) for _ in range(count)]
    minimum = _minimum(arrivals, base, standby, within)
    plan = plan_review(data)
    schedule = plan["schedule"]
    witness = plan["bottleneck"]
    assert plan == {
        "schema": "lure-review-plan-v1",
        "within": within,
        "periods": len(counts),
        "arrived": len(arrivals),
        "feasible": minimum is not None,
        "minimum_added": minimum,
        "schedule": schedule if minimum is not None else None,
        "bottleneck": witness if minimum is None else None,
    }, data
    assert plan["feasible"] is (minimum is not None), data
    assert all(type(plan[k]) is int for k in ("within", "periods", "arrived")), data

    if minimum is None:
        assert isinstance(witness, dict) and all(type(v) is int for v in witness.values()), data
        start, end = witness["start"], witness["end"]
        assert 0 <= start <= end < len(counts), data
        required = sum(start <= i and i + within <= end for i in arrivals)
        available = sum(base[start : end + 1]) + sum(standby[start : end + 1])
        assert required > available, data
        assert witness == {
            "start": start,
            "end": end,
            "required": required,
            "available": available,
            "shortfall": required - available,
        }, data
        return

    assert type(plan["minimum_added"]) is int, data
    assert isinstance(schedule, list) and len(schedule) == len(counts), data
    backlog = paid = 0
    closures = []
    for i, row in enumerate(schedule):
        assert all(type(v) is int for v in row.values()), data
        backlog += counts[i]
        free = min(backlog, base[i])
        added = row["added"]
        assert 0 <= added <= min(standby[i], backlog - free), data
        closed = free + added
        backlog -= closed
        assert row == {"added": added, "closed": closed, "open": backlog}, data
        closures.extend([i] * closed)
        paid += added
    assert backlog == 0 and paid == minimum, data
    for arrival, close in zip(arrivals, closures, strict=True):
        assert arrival <= close <= arrival + within, data


@pytest.mark.parametrize("periods", range(1, 5))
def test_exhaustive_small_capacities(periods):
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


def test_seeded_small_batches_at_every_deadline():
    rng = Random(1701)
    for periods in range(3, 8):
        for within in range(periods):
            for _ in range(20):
                arrivals = rng.choices(range(periods - within), k=rng.randint(1, 4))
                counts = [arrivals.count(i) for i in range(periods)]
                base = rng.choices((0, 0, 1, 2), k=periods)
                standby = rng.choices((0, 0, 1, 2), k=periods)
                _check(within, counts, base, standby)


@pytest.mark.parametrize(
    "within, counts, base, standby",
    [
        # Standby has to be activated before anything is due.
        (1, (2, 2, 0), (0, 2, 0), (2, 0, 0)),
        # Earlier idle slots cannot help the late batch.
        (1, (0, 3, 0), (3, 1, 0), (0, 1, 0)),
        # Neither spare edge helps the two batches competing for one interior slot.
        (1, (0, 1, 1, 0, 0), (2, 0, 1, 0, 2), (0, 0, 0, 0, 0)),
        # The deadline's free slots save all but one early activation.
        (2, (3, 0, 0), (0, 0, 2), (3, 1, 0)),
        # Enough capacity overall, but part of it arrives one period too late.
        (2, (2, 1, 0, 0), (0, 0, 0, 3), (0, 1, 0, 0)),
        # Paying the same cost at the end instead misses the first deadline.
        (1, (1, 1, 0), (0, 0, 1), (1, 0, 1)),
    ],
)
def test_timing_traps(within, counts, base, standby):
    _check(within, counts, base, standby)
