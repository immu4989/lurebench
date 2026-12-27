"""Hand-worked tolerances for unannounced, consecutive full review outages."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_continuity import review_continuity
from lurebench.review_plan import plan_review

_BILLION = 1_000_000_000


def _scenario(*rows, within=1):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _mode(limits):
    return {
        "max_outage": limits,
        "critical_starts": [i for i, length in enumerate(limits) if length == 0],
    }


def _check(data, *, minimum, committed, surge):
    original = deepcopy(data)
    report = review_continuity(data)
    assert data == original
    assert report == {
        "schema": "lure-review-continuity-v1",
        "periods": len(data["periods"]),
        "within": data["within"],
        "arrived": sum(row["arrived"] for row in data["periods"]),
        "feasible": True,
        "minimum_added": minimum,
        "bottleneck": None,
        "committed": _mode(committed),
        "surge": _mode(surge),
    }
    assert report["feasible"] is True
    for field in ("periods", "within", "arrived", "minimum_added"):
        assert type(report[field]) is int
    for mode in (report["committed"], report["surge"]):
        assert all(type(value) is int for values in mode.values() for value in values)


def test_reference_surge_can_clear_each_batch_on_its_inclusive_deadline():
    data = _scenario((2, 2, 0), (2, 2, 0), (0, 0, 2))
    _check(data, minimum=0, committed=[0, 0, 1], surge=[1, 1, 1])


def test_no_advance_surge_or_double_counting_committed_standby():
    data = _scenario((3, 1, 2), (0, 1, 1), (0, 0, 3))
    # The plan leaves two open after period 0. An outage at 1 cannot be
    # anticipated by using standby at 0. An outage at 0 leaves only two
    # slots at 1, since its one added slot is already part of standby.
    assert [step["closed"] for step in plan_review(data)["schedule"]] == [1, 2, 0]
    _check(data, minimum=1, committed=[0, 0, 1], surge=[0, 0, 1])


def test_recovery_uses_planned_additions_or_all_standby_in_their_own_period():
    data = _scenario((0, 8, 0), (4, 1, 0), (0, 1, 3))
    # Losing period 0 leaves both committed additions intact. Losing 1
    # requires the third standby slot at 2; losing 2 removes all of them.
    _check(data, minimum=2, committed=[1, 0, 0], surge=[2, 1, 0])


def test_fifo_backlog_can_use_idle_base_but_late_catch_up_is_not_timely():
    data = _scenario((2, 0, 0), (3, 1, 0), (0, 2, 0), (0, 5, 0), within=2)
    # After losing 0 and 1, both older cases must close at 2. All three
    # newer cases then fit at 3, even though the original plan closes only
    # two there. Losing 2 as well misses the first deadline.
    _check(data, minimum=0, committed=[2, 1, 0, 0], surge=[2, 1, 0, 0])


def test_later_arrivals_can_bind_even_after_the_first_deadline_is_met():
    data = _scenario((2, 2, 0), (0, 1, 0), (2, 1, 0), (0, 0, 0), (0, 1, 1), (0, 5, 0), within=2)
    # Losing 0 uses both slots at 1 and 2 for the first batch. The new
    # batch at 2 now needs standby at 4, even with five idle slots at 5.
    _check(data, minimum=0, committed=[0, 1, 0, 1, 0, 1], surge=[1, 3, 2, 1, 0, 1])


def test_same_period_deadlines_split_quiet_runs_and_clip_at_horizon():
    data = _scenario(
        (0, 4, 0),
        (1, 1, 2),
        (0, 0, 0),
        (0, 4, 2),
        (2, 1, 1),
        (0, 5, 0),
        (0, 0, 0),
        within=0,
    )
    limits = [1, 0, 2, 1, 0, 2, 1]
    _check(data, minimum=1, committed=limits, surge=limits)


def test_single_period_zero_tolerance_is_still_feasible():
    _check(_scenario((1, 0, 1), within=0), minimum=1, committed=[0], surge=[0])


def test_maximum_horizon_window_and_arrivals():
    # The penultimate period has all the base. Only surge can lose that
    # period and recover on the deadline. Starting on the last day is safe.
    rows = [(_BILLION, 0, 0)] + [(0, 0, 0)] * 3657 + [(0, _BILLION, 0), (0, 0, _BILLION)]
    _check(
        _scenario(*rows, within=3659),
        minimum=0,
        committed=[*range(3658, -1, -1), 1],
        surge=[*range(3659, 0, -1), 1],
    )


def test_infeasible_even_with_standby_preserves_original_witness_without_modes():
    data = _scenario((0, 7, 7), (3, 1, 0), (2, 1, 0), (0, 0, 1))
    plan = plan_review(data)
    assert plan["bottleneck"] is not None
    report = review_continuity(data)
    assert report["feasible"] is False
    assert report == {
        "schema": "lure-review-continuity-v1",
        "periods": 4,
        "within": 1,
        "arrived": 5,
        "feasible": False,
        "minimum_added": None,
        "bottleneck": plan["bottleneck"],
        "committed": None,
        "surge": None,
    }


class _Count(int):
    pass


@pytest.mark.parametrize("key", ["within", "arrived", "base", "standby"])
@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None, -1, _BILLION + 1])
def test_counts_follow_planners_plain_integer_rules(key, bad):
    data = _scenario((1, 1, 1), (0, 0, 0))
    target = data if key == "within" else data["periods"][0]
    target[key] = bad
    with pytest.raises(ValueError):
        review_continuity(data)


@pytest.mark.parametrize(
    "data",
    [
        None,
        OrderedDict(_scenario((1, 1, 0), within=0)),
        dict(_scenario((1, 1, 0), within=0), schema="lure-review-capacity-v2"),
        dict(_scenario((1, 1, 0), within=0), start=0),
        dict(_scenario(within=0), periods=({"arrived": 1, "base": 1, "standby": 0},)),
        dict(_scenario(within=0), periods=[{"arrived": 1, "base": 1}]),
        dict(_scenario(within=0), periods=[dict(arrived=1, base=1, standby=0, added=0)]),
        _scenario(within=0),
        _scenario((0, 1, 1), (0, 0, 0)),
        _scenario((1, 1, 0), *[(0, 0, 0)] * 3660),
        _scenario((_BILLION, _BILLION, 0), (1, 1, 0), within=0),
        _scenario((1, 1, 0)),  # Missing follow-up even though the case could close early.
        _scenario((1, 0, 0), (0, 0, 0), (1, 1, 0)),  # Invalid despite earlier overload.
    ],
)
def test_rejects_invalid_scenarios_just_like_plan_review(data):
    with pytest.raises(ValueError):
        plan_review(data)
    with pytest.raises(ValueError):
        review_continuity(data)
