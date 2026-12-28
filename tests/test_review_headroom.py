"""Hand-worked limits for unexpected arrivals under the original review plan."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_headroom import review_headroom
from lurebench.review_plan import plan_review

_BILLION = 1_000_000_000


def _scenario(*rows, within=1):
    return {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }


def _mode(limits, deadlines):
    guaranteed = min(limits)
    return {
        "extra_by_period": limits,
        "binding_deadline": deadlines,
        "guaranteed_extra": guaranteed,
        "weakest_periods": [i for i, limit in enumerate(limits) if limit == guaranteed],
    }


def _check(data, *, minimum, committed, surge):
    original = deepcopy(data)
    report = review_headroom(data)
    assert data == original
    assert report == {
        "schema": "lure-review-headroom-v1",
        "periods": len(data["periods"]),
        "within": data["within"],
        "arrived": sum(row["arrived"] for row in data["periods"]),
        "feasible": True,
        "minimum_added": minimum,
        "bottleneck": None,
        "committed": committed,
        "surge": surge,
    }
    assert report["feasible"] is True
    for key in ("periods", "within", "arrived", "minimum_added"):
        assert type(report[key]) is int
    for mode in (report["committed"], report["surge"]):
        assert type(mode["guaranteed_extra"]) is int
        for key in ("extra_by_period", "binding_deadline", "weakest_periods"):
            assert all(type(value) is int for value in mode[key])


def test_reference_later_deadline_binds_only_for_committed_slots():
    data = _scenario((2, 2, 0), (2, 2, 0), (0, 1, 2))
    _check(
        data,
        minimum=0,
        committed=_mode([1, 1], [2, 2]),
        surge=_mode([2, 3], [1, 2]),
    )


def test_surge_starts_before_service_but_cannot_anticipate_arrivals():
    data = _scenario((3, 1, 2), (0, 1, 2), (0, 3, 0), (0, 1, 0))
    # Starting at 1 leaves two older cases to close that period. Only one
    # of the three surge slots is free: the planned addition is not a fourth.
    # Starting at 2 instead inherits all three original closures.
    assert [step["closed"] for step in plan_review(data)["schedule"]] == [1, 2, 0, 0]
    _check(
        data,
        minimum=1,
        committed=_mode([0, 3, 4], [1, 2, 3]),
        surge=_mode([3, 4, 4], [1, 2, 3]),
    )


def test_displaced_work_binds_two_periods_later_at_first_of_tied_deadlines():
    data = _scenario(
        (1, 1, 0), (0, 1, 0), (4, 3, 0), (1, 2, 0), (0, 0, 0), (0, 1, 0), (0, 7, 0),
        within=2,
    )
    # Three extras at 0 finish by 2 but leave only three slots for the four
    # cases due at 4. At 5 one more slot and one more due case preserve the
    # deficit. The spare capacity at 6 cannot repair either missed deadline.
    mode = _mode([2, 2, 1, 1, 8], [4, 4, 4, 5, 6])
    _check(data, minimum=0, committed=mode, surge=mode)


def test_same_period_deadlines_include_empty_periods_and_expire_idle_capacity():
    data = _scenario((0, 6, 2), (3, 1, 4), (0, 3, 0), (1, 1, 2), within=0)
    _check(
        data,
        minimum=2,
        committed=_mode([6, 0, 3, 0], [0, 1, 2, 3]),
        surge=_mode([8, 2, 3, 2], [0, 1, 2, 3]),
    )


def test_single_period_zero_headroom_is_feasible_in_both_modes():
    data = _scenario((_BILLION, 0, _BILLION), within=0)
    _check(data, minimum=_BILLION, committed=_mode([0], [0]), surge=_mode([0], [0]))


def test_maximum_window_has_one_eligible_start_and_no_cap_on_extra_cases():
    rows = [(1, _BILLION, _BILLION)] + [(0, _BILLION, _BILLION)] * 3659
    _check(
        _scenario(*rows, within=3659),
        minimum=0,
        committed=_mode([3_659_999_999_999], [3659]),
        surge=_mode([7_319_999_999_999], [3659]),
    )


def test_infeasible_plan_returns_original_bottleneck_and_no_modes():
    data = _scenario((0, 7, 7), (3, 1, 0), (2, 1, 0), (0, 0, 1))
    witness = plan_review(data)["bottleneck"]
    assert witness is not None
    report = review_headroom(data)
    assert report["feasible"] is False
    assert report == {
        "schema": "lure-review-headroom-v1",
        "periods": 4,
        "within": 1,
        "arrived": 5,
        "feasible": False,
        "minimum_added": None,
        "bottleneck": witness,
        "committed": None,
        "surge": None,
    }


class _Count(int):
    pass


@pytest.mark.parametrize("key", ["within", "arrived", "base", "standby"])
@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None, -1, _BILLION + 1])
def test_counts_must_be_plain_integers_in_range(key, bad):
    data = _scenario((1, 1, 1), (1, 1, 0), (0, 0, 0))
    target = data if key == "within" else data["periods"][0]
    target[key] = bad
    with pytest.raises(ValueError):
        review_headroom(data)


@pytest.mark.parametrize(
    "data",
    [
        None,
        OrderedDict(_scenario((1, 1, 0), within=0)),
        dict(_scenario((1, 1, 0), within=0), schema="lure-review-capacity-v2"),
        dict(_scenario((1, 1, 0), within=0), extra=1),
        dict(_scenario(within=0), periods=({"arrived": 1, "base": 1, "standby": 0},)),
        dict(_scenario(within=0), periods=[{"arrived": 1, "base": 1}]),
        dict(_scenario(within=0), periods=[dict(arrived=1, base=1, standby=0, added=1)]),
        _scenario(within=0),
        _scenario((1, 1, 0), *[(0, 0, 0)] * 3660),
        _scenario((0, 1, 1), (0, 0, 0)),
        _scenario((_BILLION, _BILLION, 0), (1, 1, 0), within=0),
        _scenario((1, 1, 0)),  # Even immediate closures need full follow-up.
        _scenario((1, 0, 0), (0, 0, 0), (1, 1, 0)),  # Invalid despite earlier overload.
    ],
)
def test_rejects_invalid_capacity_scenarios(data):
    with pytest.raises(ValueError):
        review_headroom(data)
