"""Hand-worked staffing minima and the review planner's public API contract."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_plan import plan_review

_BILLION = 1_000_000_000


def _scenario(*rows, within=1):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _plan(data, minimum):
    original = deepcopy(data)
    plan = plan_review(data)
    assert data == original
    assert type(plan) is dict
    assert plan.keys() == {
        "schema",
        "within",
        "periods",
        "arrived",
        "feasible",
        "minimum_added",
        "schedule",
        "bottleneck",
    }
    assert type(plan["schema"]) is str and plan["schema"] == "lure-review-plan-v1"
    for key in ("within", "periods", "arrived"):
        assert type(plan[key]) is int
    assert plan["within"] == data["within"]
    assert plan["periods"] == len(data["periods"])
    assert plan["arrived"] == sum(row["arrived"] for row in data["periods"])
    assert plan["feasible"] is (minimum is not None)
    assert plan["minimum_added"] == minimum
    return plan


def _schedule(data, minimum):
    plan = _plan(data, minimum)
    assert type(plan["minimum_added"]) is int
    assert plan["bottleneck"] is None
    schedule = plan["schedule"]
    assert type(schedule) is list
    periods, within = data["periods"], data["within"]
    backlog = paid = closed = due = 0
    for i, (row, step) in enumerate(zip(periods, schedule, strict=True)):
        assert type(step) is dict and step.keys() == {"added", "closed", "open"}
        assert all(type(value) is int for value in step.values())
        backlog += row["arrived"]
        free = min(backlog, row["base"])
        assert 0 <= step["added"] <= min(row["standby"], backlog - free)
        assert step["closed"] == free + step["added"]
        backlog -= step["closed"]
        assert step["open"] == backlog
        paid += step["added"]
        closed += step["closed"]
        # Under FIFO the first 'due' cases must already have closed.
        if i >= within:
            due += periods[i - within]["arrived"]
        assert closed >= due
    assert backlog == 0
    assert closed == due == plan["arrived"]
    assert paid == minimum
    return schedule


def test_buy_before_first_deadline_to_leave_base_for_the_next_batch():
    data = _scenario((2, 0, 2), (2, 2, 0), (0, 0, 0))
    assert _schedule(data, 2) == [
        {"added": 2, "closed": 2, "open": 0},
        {"added": 0, "closed": 2, "open": 0},
        {"added": 0, "closed": 0, "open": 0},
    ]


def test_free_slots_on_inclusive_deadlines_avoid_all_standby():
    data = _scenario((4, 1, 5), (3, 2, 4), (0, 1, 4), (0, 7, 2), within=2)
    assert _schedule(data, 0) == [
        {"added": 0, "closed": 1, "open": 3},
        {"added": 0, "closed": 2, "open": 4},
        {"added": 0, "closed": 1, "open": 3},
        {"added": 0, "closed": 3, "open": 0},
    ]


def test_same_period_uses_only_the_standby_needed_after_base():
    assert _schedule(_scenario((5, 2, 9), within=0), 3) == [{"added": 3, "closed": 5, "open": 0}]


def test_first_batch_needs_two_extras_despite_enough_base_overall():
    # Any split across periods 0 through 2 works. Period 3 is too late.
    data = _scenario((4, 1, 3), (2, 0, 3), (0, 1, 3), (0, 5, 3), within=2)
    _schedule(data, 2)


def test_surplus_between_batches_cannot_help_either_shortage():
    # The middle five free slots are too late for the first batch and too
    # early for the second. Either of the last two periods can supply extras.
    data = _scenario((3, 0, 3), (0, 1, 0), (0, 5, 0), (4, 0, 3), (0, 1, 5))
    _schedule(data, 2 + 3)


def test_maximum_horizon_and_arrivals_one_free_slot_short_at_last_deadline():
    rows = [(_BILLION, 0, 0)] + [(0, 0, 0)] * 3658 + [(0, _BILLION - 1, _BILLION)]
    schedule = _schedule(_scenario(*rows, within=3659), 1)
    assert schedule[-1] == {"added": 1, "closed": _BILLION, "open": 0}


def test_large_unused_capacity_does_not_roll_forward_or_cap_total_slots():
    rows = [(0, _BILLION, _BILLION)] * 3 + [(_BILLION, 0, _BILLION)]
    _schedule(_scenario(*rows, within=0), _BILLION)


@pytest.mark.parametrize(
    "data",
    [
        _scenario((1, 0, 0), within=0),
        _scenario((0, 3, 0), (3, 1, 1), (0, 0, 0)),
        _scenario((2, 0, 0), (1, 1, 0), (0, 9, 9)),
        _scenario((1, 1, 0), (4, 1, 1), within=0),
        _scenario((_BILLION, 0, _BILLION - 1), (0, 0, 0)),
        # Each batch alone fits. Together the first two need six slots in
        # [1, 4], which has four. The arrival at 4 is not due in that window.
        _scenario(
            (0, 4, 4),
            (3, 0, 0),
            (3, 1, 1),
            (0, 1, 1),
            (1, 0, 0),
            (0, 9, 0),
            (0, 0, 0),
            within=2,
        ),
    ],
)
def test_infeasible_returns_only_a_provable_interval_shortage(data):
    plan = _plan(data, None)
    assert plan["minimum_added"] is None and plan["schedule"] is None
    witness = plan["bottleneck"]
    assert type(witness) is dict
    assert witness.keys() == {"start", "end", "required", "available", "shortfall"}
    assert all(type(value) is int for value in witness.values())
    start, end = witness["start"], witness["end"]
    periods = data["periods"]
    assert 0 <= start <= end < len(periods)
    required = sum(periods[i]["arrived"] for i in range(start, end - data["within"] + 1))
    available = sum(row["base"] + row["standby"] for row in periods[start : end + 1])
    assert witness["required"] == required
    assert witness["available"] == available
    assert witness["shortfall"] == required - available > 0


@pytest.mark.parametrize(
    "data",
    [
        _scenario(within=0),
        _scenario((1, 1, 0), *[(0, 0, 0)] * 3660),
        _scenario((0, 1, 1), (0, 0, 0)),
        _scenario((1, 1, 0), (_BILLION, _BILLION, 0), within=0),
        _scenario((1, 1, 0), within=-1),
        _scenario((1, 1, 0), within=3660),
        # Even immediately serviceable arrivals require full follow-up.
        _scenario((1, 1, 0)),
        _scenario((1, 1, 0), (1, 1, 0), (0, 0, 0), within=2),
        # Validate the whole horizon before reporting an earlier shortage.
        _scenario((1, 0, 0), (0, 0, 0), (1, 0, 0)),
        _scenario((1, 0, 0), (0, -1, 0), within=0),
    ],
)
def test_invalid_horizon_arrival_total_or_incomplete_deadlines(data):
    with pytest.raises(ValueError):
        plan_review(data)


class _Count(int):
    pass


@pytest.mark.parametrize("key", ["within", "arrived", "base", "standby"])
@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None, -1, _BILLION + 1])
def test_numbers_require_plain_integers_in_range(key, bad):
    data = _scenario((2, 2, 0), (1, 1, 1), (0, 0, 0))
    obj = data if key == "within" else data["periods"][1]
    obj[key] = bad
    with pytest.raises(ValueError):
        plan_review(data)


@pytest.mark.parametrize("key", ["schema", "within", "periods", "arrived", "base", "standby"])
def test_missing_fields(key):
    data = _scenario((1, 1, 0), (0, 0, 0))
    obj = data if key in data else data["periods"][1]
    del obj[key]
    with pytest.raises(ValueError):
        plan_review(data)


class _Periods(list):
    pass


class _Schema(str):
    pass


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        OrderedDict(_scenario((1, 1, 0), within=0)),
        dict(_scenario((1, 1, 0), within=0), schema=_Schema("lure-review-capacity-v1")),
        dict(_scenario((1, 1, 0), within=0), schema="lure-review-capacity-v2"),
        dict(_scenario((1, 1, 0), within=0), carry_in=1),
        dict(_scenario(within=0), periods=None),
        dict(_scenario(within=0), periods=({"arrived": 1, "base": 1, "standby": 0},)),
        dict(_scenario(within=0), periods=_Periods([dict(arrived=1, base=1, standby=0)])),
        dict(_scenario(within=0), periods=[None]),
        dict(_scenario(within=0), periods=[[1, 1, 0]]),
        dict(_scenario(within=0), periods=[OrderedDict(arrived=1, base=1, standby=0)]),
        dict(_scenario(within=0), periods=[dict(arrived=1, base=1, standby=0, open=1)]),
    ],
)
def test_exact_input_schema_and_plain_containers(bad):
    with pytest.raises(ValueError):
        plan_review(bad)
