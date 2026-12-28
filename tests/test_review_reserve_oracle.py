"""Price fixed reservations by replaying every tiny arrival distribution through FIFO."""

from itertools import combinations_with_replacement, product

import pytest

from lurebench.review_reserve import reserve_review


def _meets_deadlines(within, counts, slots, impulse):
    pending = []
    for t, count in enumerate(counts):
        pending.extend([t + within] * (count + impulse.count(t)))
        del pending[: slots[t]]
        if pending and pending[0] <= t:
            return False
    return not pending


def _safe_reservations(within, counts, base, standby, extra):
    # A multiset of release times represents one distribution, including
    # split bursts, arrivals in initially empty periods and no extras at all.
    eligible = range(len(counts) - within)
    impulses = [
        impulse
        for total in range(extra + 1)
        for impulse in combinations_with_replacement(eligible, total)
    ]
    safe = set()
    for reserved in product(*(range(limit + 1) for limit in standby)):
        # The same slots are available from period zero in every replay.
        slots = [b + z for b, z in zip(base, reserved, strict=True)]
        if all(_meets_deadlines(within, counts, slots, impulse) for impulse in impulses):
            safe.add(reserved)
    return safe


def _check(within, counts, base, standby, extra):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [
            {"arrived": a, "base": b, "standby": s}
            for a, b, s in zip(counts, base, standby, strict=True)
        ],
    }
    safe = _safe_reservations(within, counts, base, standby, extra)
    minimum = min(map(sum, safe), default=None)
    plan = reserve_review(data, extra)
    reserved, proof, witness = plan["reserved"], plan["lower_bound"], plan["bottleneck"]
    case = (data, extra)
    assert plan == {
        "schema": "lure-review-reserve-v1",
        "periods": len(counts),
        "within": within,
        "arrived": sum(counts),
        "extra": extra,
        "feasible": bool(safe),
        "minimum_reserved": minimum,
        "reserved": reserved if safe else None,
        "lower_bound": proof if safe else None,
        "bottleneck": None if safe else witness,
    }, case
    assert plan["feasible"] is bool(safe), case
    assert all(type(plan[k]) is int for k in ("periods", "within", "arrived", "extra")), case

    if not safe:
        assert type(witness) is dict and all(type(v) is int for v in witness.values()), case
        start, end = witness["start"], witness["end"]
        assert 0 <= start <= end - within and end < len(counts), case
        required = sum(counts[start : end + 1 - within]) + extra
        available = sum(base[start : end + 1]) + sum(standby[start : end + 1])
        assert required > available, case
        assert witness == {
            "start": start,
            "end": end,
            "required": required,
            "available": available,
            "shortfall": required - available,
        }, case
        return

    assert type(plan["minimum_reserved"]) is int, case
    assert type(reserved) is list and all(type(z) is int for z in reserved), case
    assert tuple(reserved) in safe and sum(reserved) == minimum, case
    assert type(proof) is list, case
    bound = 0
    previous_paid_end = -1
    for interval in proof:
        assert type(interval) is list and len(interval) == 3, case
        assert all(type(v) is int for v in interval), case
        start, paid_end, end = interval
        # Only paid intervals must be disjoint; the full windows may overlap.
        assert previous_paid_end < start <= paid_end <= end < len(counts), case
        assert start + within <= end, case
        required = sum(counts[start : end + 1 - within]) + extra
        contribution = required - sum(base[start : end + 1]) - sum(standby[paid_end + 1 : end + 1])
        assert contribution > 0, case
        bound += contribution
        previous_paid_end = paid_end
    assert bound == minimum, case


@pytest.mark.parametrize("periods", range(1, 5))
def test_every_small_reservation_and_distribution(periods):
    # All ternary triples through two periods, then all binary triples.
    values = range(3 if periods <= 2 else 2)
    capacities = list(product(values, repeat=periods))
    for within in range(periods):
        for prefix in product(values, repeat=periods - within):
            if not any(prefix):
                continue
            counts = prefix + (0,) * within
            for base, standby, extra in product(capacities, capacities, range(3)):
                _check(within, counts, base, standby, extra)


@pytest.mark.parametrize(
    "within, counts, base, standby, extra",
    [
        # A shared reservation handles both concentrated and split arrivals.
        (1, (2, 2, 0), (2, 2, 0), (0, 2, 0), 2),
        (1, (2, 2, 0), (2, 2, 0), (0, 2, 0), 3),
        # Reserve six slots even though at most two of them will be used.
        (0, (1, 0, 0), (1, 0, 0), (2, 2, 2), 2),
        # Clear baseline work before a possible later burst.
        (1, (2, 1, 0), (0, 3, 0), (1, 0, 0), 1),
        # Both overlapping deadline windows need the middle standby slot.
        (1, (1, 1, 0), (1, 0, 1), (1, 1, 1), 2),
        # Three eligible release times and several equally cheap bookings.
        (2, (2, 0, 1, 0, 0), (1, 1, 1, 1, 1), (1, 2, 2, 2, 1), 4),
    ],
)
def test_fixed_booking_traps(within, counts, base, standby, extra):
    _check(within, counts, base, standby, extra)
