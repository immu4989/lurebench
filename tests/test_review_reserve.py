"""Hand-worked fixed review reservations and their optimality certificates."""

from collections import OrderedDict
from copy import deepcopy
from itertools import accumulate

import pytest

from lurebench.review_reserve import reserve_review

_BILLION = 1_000_000_000
_MAX_EXTRA = 10**13


def _scenario(*rows, within=1):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _plan(data, *, extra, minimum):
    original = deepcopy(data)
    plan = reserve_review(data, extra)
    assert data == original
    assert type(plan) is dict
    assert plan.keys() == {
        "schema",
        "periods",
        "within",
        "arrived",
        "extra",
        "feasible",
        "minimum_reserved",
        "reserved",
        "lower_bound",
        "bottleneck",
    }
    assert plan["schema"] == "lure-review-reserve-v1"
    for key in ("periods", "within", "arrived", "extra"):
        assert type(plan[key]) is int
    assert plan["periods"] == len(data["periods"])
    assert plan["within"] == data["within"]
    assert plan["arrived"] == sum(row["arrived"] for row in data["periods"])
    assert plan["extra"] == extra
    assert plan["feasible"] is (minimum is not None)
    assert plan["minimum_reserved"] == minimum
    return plan


def _reservations(data, *, extra, minimum):
    plan = _plan(data, extra=extra, minimum=minimum)
    assert type(plan["minimum_reserved"]) is int
    assert plan["bottleneck"] is None
    rows, delay = data["periods"], data["within"]
    reserved = plan["reserved"]
    assert type(reserved) is list and len(reserved) == len(rows)
    assert sum(reserved) == minimum
    capacity = []
    for row, paid in zip(rows, reserved, strict=True):
        assert type(paid) is int and 0 <= paid <= row["standby"]
        capacity.append(row["base"] + paid)

    # At each eligible release, older work and the new batch must fit by
    # its deadline even if all extras arrive then. Idle slots expire.
    slots = list(accumulate(capacity, initial=0))
    backlog = 0
    for i in range(len(rows) - delay):
        backlog += rows[i]["arrived"]
        assert slots[i + delay + 1] - slots[i] >= backlog + extra
        backlog = max(0, backlog - capacity[i])

    proof = plan["lower_bound"]
    assert type(proof) is list
    previous_paid_end = -1
    bound = 0
    for interval in proof:
        assert type(interval) is list and len(interval) == 3
        assert all(type(index) is int for index in interval)
        start, paid_end, end = interval
        assert previous_paid_end < start <= paid_end <= end < len(rows)
        assert start + delay <= end
        required = sum(row["arrived"] for row in rows[start : end + 1 - delay]) + extra
        base = sum(row["base"] for row in rows[start : end + 1])
        tail = sum(row["standby"] for row in rows[paid_end + 1 : end + 1])
        contribution = required - base - tail
        assert contribution > 0
        bound += contribution
        previous_paid_end = paid_end
    assert bound == minimum
    return reserved


def test_reference_reuses_the_same_two_slots_for_either_release():
    data = _scenario((2, 2, 0), (2, 2, 2), (0, 0, 0))
    assert _reservations(data, extra=2, minimum=2) == [0, 2, 0]


def test_overlapping_windows_require_disjoint_paid_prefixes():
    # Both [0, 1] and [1, 2] need three reservations. Only one can be
    # shared, so even after crediting all standby at 1, period 0 owes two.
    data = _scenario((1, 1, 2), (0, 0, 1), (0, 0, 2))
    assert _reservations(data, extra=3, minimum=5) == [2, 1, 2]


def test_advance_service_protects_a_later_arrival():
    # Each batch plus one extra fits by itself on base. Together they need
    # six slots by 2, forcing two older cases to close before release 1.
    data = _scenario((3, 0, 2), (2, 4, 0), (0, 0, 0))
    assert _reservations(data, extra=1, minimum=2) == [2, 0, 0]


def test_tied_schedules_must_also_cover_the_middle_window():
    # The outer pairs each cost two. Both [2, 0, 2, 0] and [1, 1, 1, 1]
    # work, but [2, 0, 0, 2] leaves a release at 1 unprotected.
    data = _scenario((1, 1, 2), (0, 0, 2), (0, 0, 2), (0, 0, 2))
    _reservations(data, extra=2, minimum=4)


def test_idle_capacity_between_deadlines_cannot_cover_either_shortage():
    # Three slots must be bought by day 2 (either split works) and three
    # more on day 6. Day 3 covers all intermediate releases on base.
    data = _scenario(
        (4, 0, 3),
        (0, 0, 1),
        (0, 3, 0),
        (0, 9, 0),
        (3, 0, 0),
        (0, 0, 0),
        (0, 2, 5),
        within=2,
    )
    reserved = _reservations(data, extra=2, minimum=6)
    assert sum(reserved[:2]) == reserved[-1] == 3


def test_base_through_inclusive_deadlines_needs_no_paid_intervals():
    data = _scenario((1, 2, 0), (0, 1, 3), (0, 1, 3))
    assert _reservations(data, extra=2, minimum=0) == [0, 0, 0]


def test_zero_extra_still_requires_baseline_service():
    data = _scenario((5, 2, 9), within=0)
    assert _reservations(data, extra=0, minimum=3) == [3]


def test_same_day_slots_are_paid_even_in_quiet_periods_across_full_horizon():
    rows = [(_BILLION, _BILLION, _BILLION)] + [(0, 0, _BILLION)] * 3659
    reserved = _reservations(_scenario(*rows, within=0), extra=_BILLION, minimum=3660 * _BILLION)
    assert reserved == [_BILLION] * 3660


def test_maximum_delay_has_one_eligible_release_and_uses_every_slot():
    rows = [(_BILLION, _BILLION, _BILLION)] + [(0, _BILLION, _BILLION)] * 3659
    data = _scenario(*rows, within=3659)
    reserved = _reservations(data, extra=7319 * _BILLION, minimum=3660 * _BILLION)
    assert reserved == [_BILLION] * 3660


@pytest.mark.parametrize(
    ("data", "extra"),
    [
        # Multiple valid shortage windows in the reference scenario.
        (_scenario((2, 2, 0), (2, 2, 2), (0, 0, 0)), 3),
        # Only [1, 3] fails. The arrival at 3 is not due until 4.
        (_scenario((0, 7, 7), (3, 0, 1), (2, 4, 0), (1, 0, 0), (0, 7, 7)), 1),
        # Idle early capacity cannot insure an empty last eligible period.
        (_scenario((1, 9, 9), (0, 0, 0), (0, 0, 0)), 1),
        (_scenario((2, 0, 1), within=0), 0),
        (_scenario((2, 0, 1), within=0), 3),  # Include extras even if baseline fails.
        (_scenario((_BILLION, _BILLION, _BILLION), within=0), _MAX_EXTRA),
    ],
)
def test_infeasible_returns_only_a_strict_shortage_witness(data, extra):
    plan = _plan(data, extra=extra, minimum=None)
    assert plan["reserved"] is None and plan["lower_bound"] is None
    witness = plan["bottleneck"]
    assert type(witness) is dict
    assert witness.keys() == {"start", "end", "required", "available", "shortfall"}
    assert all(type(value) is int for value in witness.values())
    start, end = witness["start"], witness["end"]
    rows, delay = data["periods"], data["within"]
    assert 0 <= start <= end - delay and end < len(rows)
    required = sum(row["arrived"] for row in rows[start : end + 1 - delay]) + extra
    available = sum(row["base"] + row["standby"] for row in rows[start : end + 1])
    assert witness["required"] == required
    assert witness["available"] == available
    assert witness["shortfall"] == required - available > 0


@pytest.mark.parametrize("bad", [True, False, -1, _MAX_EXTRA + 1, 1.0, "1", None, []])
def test_extra_must_be_an_integer_in_range_even_if_baseline_is_infeasible(bad):
    with pytest.raises(ValueError):
        reserve_review(_scenario((1, 0, 0), within=0), bad)


class _Count(int):
    pass


@pytest.mark.parametrize("key", ["within", "arrived", "base", "standby"])
@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None, -1, _BILLION + 1])
def test_capacity_counts_require_plain_integers_in_range(key, bad):
    data = _scenario((1, 1, 1), (1, 1, 1), (0, 0, 0))
    target = data if key == "within" else data["periods"][0]
    target[key] = bad
    with pytest.raises(ValueError):
        reserve_review(data, 1)


@pytest.mark.parametrize(
    "data",
    [
        None,
        OrderedDict(_scenario((1, 1, 0), within=0)),
        dict(_scenario((1, 1, 0), within=0), schema="lure-review-capacity-v2"),
        dict(_scenario((1, 1, 0), within=0), extra=1),
        dict(_scenario(within=0), periods=({"arrived": 1, "base": 1, "standby": 0},)),
        dict(_scenario(within=0), periods=[{"arrived": 1, "base": 1}]),
        dict(_scenario(within=0), periods=[dict(arrived=1, base=1, standby=0, reserved=1)]),
        _scenario(within=0),
        _scenario((1, 1, 0), *[(0, 0, 0)] * 3660),
        _scenario((0, 1, 1), (0, 0, 0)),  # Extras cannot replace baseline arrivals.
        _scenario((_BILLION, _BILLION, 0), (1, 1, 0), within=0),
        _scenario((1, 1, 0)),  # Missing follow-up despite immediate service.
        _scenario((1, 0, 0), (0, 0, 0), (1, 1, 0)),  # Invalid despite earlier overload.
    ],
)
def test_rejects_invalid_capacity_scenarios(data):
    with pytest.raises(ValueError):
        reserve_review(data, 1)
