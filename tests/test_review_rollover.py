"""Hand-worked joint deadlines and strict validation of adjacent count windows."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_delay import review_delay
from lurebench.review_rollover import review_rollover


def _counts(*periods, within=1, target_bps=10_000):
    return {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": target_bps,
        "periods": [{"arrived": a, "closed": c} for a, c in periods],
    }


def _window(*periods, due, overdue=0, target_bps=10_000):
    return {
        **_counts(*periods, within=len(due), target_bps=target_bps),
        "schema": "lure-review-window-counts-v1",
        "opening_overdue": overdue,
        "opening_due": list(due),
    }


def _pair(left, right):
    return {"schema": "lure-review-rollover-counts-v1", "left": left, "right": right}


def test_joint_report_restores_early_close_to_both_numerator_and_denominator():
    data = _pair(_counts((2, 1)), _window((0, 1), due=(1,)))
    original = deepcopy(data)
    assert review_delay(data["left"])["matured"] == 0
    assert review_delay(data["right"])["matured"] == 1
    report = review_rollover(data)
    assert data == original
    assert report == {
        "schema": "lure-review-rollover-v1",
        "left_periods": 1,
        "right_periods": 1,
        "within": 1,
        "target_bps": 10_000,
        "opening": 0,
        "arrived": 2,
        "closed": 2,
        "open": 0,
        "carried": 1,
        "carried_overdue": 0,
        "closed_ahead": 1,
        "matured": 2,
        "on_time": {"low": 2, "high": 2},
        "missed": {"low": 0, "high": 0},
        "required_on_time": 2,
        "target_status": "met",
        "overdue_at_end": {"low": 0, "high": 0},
    }
    bounds = {"on_time", "missed", "overdue_at_end"}
    assert type(report) is dict
    for key in bounds:
        assert type(report[key]) is dict
        assert all(type(value) is int for value in report[key].values())
    for key in report.keys() - bounds - {"schema", "target_status"}:
        assert type(report[key]) is int


@pytest.mark.parametrize(
    "left,ahead,matured",
    [
        (_counts((2, 2), within=2), 2, 2),
        (_window((2, 6), overdue=1, due=(1, 2)), 4, 5),
    ],
)
def test_no_survivors_does_not_mean_no_deadlines_in_right(left, ahead, matured):
    right = _counts((1, 1), (0, 0), within=2)
    report = review_rollover(_pair(left, right))
    assert report["carried"] == report["carried_overdue"] == 0
    assert report["closed_ahead"] == ahead
    assert report["matured"] == matured
    assert report["on_time"] == {"low": matured, "high": matured}
    assert report["overdue_at_end"] == {"low": 0, "high": 0}


@pytest.mark.parametrize("due,low", [((1, 0), 2), ((0, 1), 1)])
def test_surviving_deadline_changes_sharp_bound_even_with_same_carry_totals(due, low):
    # A, B, C arrive at 0, 2, 3 and are due at 2, 4, 5. If B survives,
    # C must use the last slot, forcing A to close on time. If C survives,
    # the two slots can instead close B then A, missing A's deadline.
    left = _counts((1, 0), (0, 0), (1, 1), (1, 1), within=2)
    right = _window((0, 0), (0, 0), due=due)
    assert review_delay(left)["on_time"] == {"low": 0, "high": 1}
    report = review_rollover(_pair(left, right))
    assert report["carried"] == report["closed_ahead"] == 1
    assert report["carried_overdue"] == 0
    assert report["matured"] == 3
    assert report["on_time"] == {"low": low, "high": 2}
    assert report["missed"] == {"low": 1, "high": 3 - low}


def test_overdue_survivor_rules_out_otherwise_attainable_upper_bound():
    # Without the seam, closing in arrival order could meet both deadlines.
    # The earlier arrival actually survived, so the second close must be late.
    left = _counts((1, 0), (1, 1))
    right = _window((0, 1), overdue=1, due=(0,))
    assert review_delay(_counts((1, 0), (1, 1), (0, 1)))["on_time"]["high"] == 2
    report = review_rollover(_pair(left, right))
    assert report["carried_overdue"] == report["closed_ahead"] == 1
    assert report["on_time"] == report["missed"] == {"low": 1, "high": 1}
    assert report["overdue_at_end"] == {"low": 0, "high": 0}
    assert report["target_status"] == "missed"


def test_shifted_opening_deadlines_and_independent_end_backlog_bounds():
    # Left closes one overdue-or-due-now case and one from each later
    # deadline. Only two of those three later deadlines are inside right.
    left = _window((2, 4), overdue=1, due=(1, 2, 2))
    right = _window((1, 1), (0, 1), overdue=1, due=(1, 1, 1))
    report = review_rollover(_pair(left, right))
    assert report["opening"] == report["closed"] == 6
    assert report["arrived"] == report["open"] == 3
    assert report["carried"] == 4
    assert report["carried_overdue"] == 1
    assert report["closed_ahead"] == 2
    assert report["matured"] == 5
    assert report["on_time"] == {"low": 2, "high": 5}
    assert report["missed"] == {"low": 0, "high": 3}
    assert report["overdue_at_end"] == {"low": 1, "high": 3}
    assert report["target_status"] == "indeterminate"


def test_no_matured_excludes_inherited_overdue_and_early_close_due_after_right():
    left = _window((1, 2), overdue=2, due=(0, 0, 2))
    right = _window((0, 1), overdue=1, due=(0, 1, 1))
    report = review_rollover(_pair(left, right))
    assert report["closed_ahead"] == report["matured"] == 0
    assert report["on_time"] == report["missed"] == {"low": 0, "high": 0}
    assert report["required_on_time"] is None
    assert report["target_status"] == "no_matured"
    assert report["overdue_at_end"] == {"low": 0, "high": 1}


@pytest.mark.parametrize(
    "target,required,status",
    [(2500, 1, "met"), (2501, 2, "indeterminate"), (7500, 3, "indeterminate"), (7501, 4, "missed")],
)
def test_zero_delay_rounds_once_on_combined_maturities(target, required, status):
    left = _window((3, 2), due=(), overdue=1, target_bps=target)
    right = _window((1, 1), due=(), overdue=2, target_bps=target)
    report = review_rollover(_pair(left, right))
    assert report["carried"] == report["carried_overdue"] == 2
    assert report["closed_ahead"] == 0
    assert report["matured"] == 4
    assert report["on_time"] == report["missed"] == {"low": 1, "high": 3}
    assert report["overdue_at_end"] == {"low": 2, "high": 2}
    assert report["required_on_time"] == required
    assert report["target_status"] == status


def test_maximum_combined_horizon_and_billion_unique_cases_exclude_double_counted_carry():
    # The final slot can close either batch from the seam or the new arrivals.
    # Only the batch due in that slot can add to the 100M early closures.
    batch = 300_000_000
    left = _window((400_000_000, 100_000_000), due=[0] * 3658 + [batch])
    right = _window(*([(0, 0)] * 3658), (batch, 2 * batch), due=[0] * 3657 + [batch, batch])
    report = review_rollover(_pair(left, right))
    assert report["left_periods"] == 1
    assert report["right_periods"] == report["within"] == 3659
    assert report["opening"] == report["open"] == batch
    assert report["arrived"] == report["matured"] == 700_000_000
    assert report["carried"] == 600_000_000
    assert report["closed_ahead"] == 100_000_000
    assert report["on_time"] == {"low": 100_000_000, "high": 400_000_000}
    assert report["missed"] == {"low": 300_000_000, "high": 600_000_000}
    assert report["overdue_at_end"] == {"low": 0, "high": batch}


@pytest.mark.parametrize(
    "left,right",
    [
        (_counts((1, 1)), _counts((1, 0), within=0)),
        (_counts((1, 1)), _counts((1, 0), target_bps=9999)),
        (_counts((1, 1)), _counts((1, 0), *([(0, 0)] * 3659))),
        # The inherited case counts toward the joint cap even though it closed.
        (_window((999_999_999, 1), due=(0,), overdue=1), _window((1, 0), due=(999_999_999,))),
        (_counts((1, 0)), _counts((1, 0))),
        (_counts((1, 1)), _window((0, 0), due=(1,))),
        (_counts((1, 0)), _window((0, 0), due=(2,))),
    ],
    ids=["delay", "target", "period-limit", "case-limit", "lost", "invented", "excess"],
)
def test_individually_valid_windows_must_agree_and_respect_joint_limits(left, right):
    review_delay(left)
    review_delay(right)
    with pytest.raises(ValueError):
        review_rollover(_pair(left, right))


@pytest.mark.parametrize(
    "left,right",
    [
        # Nothing was due before the seam.
        (_counts((1, 0)), _window((0, 0), overdue=1, due=(0,))),
        # Only one release can contribute to each deadline bucket.
        (_counts((1, 0), (1, 0), within=2), _window((0, 0), due=(2, 0))),
        # Even a bucket beyond the right horizon must match its original release.
        (_window((1, 0), due=(0, 1, 0)), _window((0, 0), due=(0, 1, 1))),
        # Both closures precede the last arrival. Keeping the middle arrival
        # would require closing that last arrival before it was released.
        (_counts((1, 0), (1, 2), (1, 0), within=2), _window((0, 0), due=(1, 0))),
    ],
    ids=["excess-overdue", "excess-due", "shifted-opening", "closure-before-release"],
)
def test_matching_carry_totals_can_still_be_infeasible(left, right):
    assert review_delay(left)["open"] == review_delay(right)["opening"]
    data = _pair(left, right)
    original = deepcopy(data)
    with pytest.raises(ValueError):
        review_rollover(data)
    assert data == original


class _Schema(str):
    pass


@pytest.mark.parametrize("key", ["schema", "left", "right"])
def test_missing_envelope_field(key):
    data = _pair(_counts((1, 1)), _counts((1, 1)))
    del data[key]
    with pytest.raises(ValueError):
        review_rollover(data)


def test_strict_rollover_envelope():
    data = _pair(_counts((1, 1)), _counts((1, 1)))
    for bad in (
        None,
        [data],
        OrderedDict(data),
        dict(data, schema=_Schema(data["schema"])),
        dict(data, schema="lure-review-rollover-counts-v2"),
        dict(data, schema="lure-review-rollover-v1"),
        dict(data, counts_sha256="0" * 64),
    ):
        with pytest.raises(ValueError):
            review_rollover(bad)


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        _counts((0, 0)),
        _counts((0, 1), (1, 0)),
        dict(_counts((1, 1)), opening_overdue=0),
        dict(_counts((1, 1)), schema="lure-review-window-counts-v1"),
    ],
)
def test_ordinary_windows_must_be_complete_valid_counts_on_both_sides(side, bad):
    data = _pair(_counts((1, 1)), _counts((1, 1)))
    data[side] = bad
    with pytest.raises(ValueError):
        review_rollover(data)


@pytest.mark.parametrize("side", ["left", "right"])
@pytest.mark.parametrize(
    "fields",
    [
        {"schema": "lure-review-counts-v1"},
        {"within": True},
        {"target_bps": 10_000.0},
        {"opening_overdue": False},
        {"opening_due": [True]},
        {"opening_due": (1,)},
        {"opening_due": [1, 0]},
        {"opening_due": [0]},
        {"periods": [{"arrived": True, "closed": 1}]},
        {"periods": [{"arrived": 1, "closed": 1.0}]},
        {"periods": [{"arrived": 1, "closed": 1, "id": "synthetic"}]},
        {"periods": [{"arrived": 0, "closed": 2}, {"arrived": 2, "closed": 0}]},
    ],
)
def test_both_nested_windows_require_strict_review_counts(side, fields):
    data = _pair(_window((1, 1), due=(1,)), _window((1, 1), due=(1,)))
    data[side].update(fields)
    with pytest.raises(ValueError):
        review_rollover(data)
