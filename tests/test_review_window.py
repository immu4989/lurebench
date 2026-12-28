"""Hand-worked bounds and strict inputs for windows with cases open at entry."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_delay import review_delay


def _window(*periods, overdue=1, due=(1,), target_bps=7500):
    return {
        "schema": "lure-review-window-counts-v1",
        "within": len(due),
        "target_bps": target_bps,
        "opening_overdue": overdue,
        "opening_due": list(due),
        "periods": [{"arrived": a, "closed": c} for a, c in periods],
    }


def test_window_report_and_sharp_marginals_without_mutating_counts():
    counts = _window((1, 1), (1, 1))
    original = deepcopy(counts)
    report = review_delay(counts)
    assert counts == original
    assert report == {
        "schema": "lure-review-window-delay-v1",
        "periods": 2,
        "within": 1,
        "target_bps": 7500,
        "opening": 2,
        "opening_overdue": 1,
        "arrived": 2,
        "closed": 2,
        "open": 2,
        "matured": 2,
        "not_yet_due": 1,
        "on_time": {"low": 0, "high": 2},
        "missed": {"low": 0, "high": 2},
        "opening_overdue_remaining": {"low": 0, "high": 1},
        "overdue_at_end": {"low": 1, "high": 2},
        "required_on_time": 2,
        "target_status": "indeterminate",
    }
    bounds = {"on_time", "missed", "opening_overdue_remaining", "overdue_at_end"}
    assert type(report) is dict
    for key in bounds:
        assert type(report[key]) is dict
        assert all(type(value) is int for value in report[key].values())
    for key in report.keys() - bounds - {"schema", "target_status"}:
        assert type(report[key]) is int


@pytest.mark.parametrize(
    "target_bps,required,status",
    [
        (1, 1, "met"),
        (5000, 2, "met"),
        (5001, 3, "indeterminate"),
        (7500, 3, "indeterminate"),
        (7501, 4, "missed"),
        (10_000, 4, "missed"),
    ],
)
def test_zero_delay_target_uses_only_new_cases(target_bps, required, status):
    # One of the three closes can be the already overdue case.
    report = review_delay(_window((4, 3), due=(), target_bps=target_bps))
    assert report["matured"] == 4
    assert report["on_time"] == {"low": 2, "high": 3}
    assert report["missed"] == {"low": 1, "high": 2}
    assert report["opening_overdue_remaining"] == {"low": 0, "high": 1}
    assert report["overdue_at_end"] == {"low": 2, "high": 2}
    assert report["required_on_time"] == required
    assert report["target_status"] == status


@pytest.mark.parametrize(
    "counts,not_yet_due,remaining",
    [
        (_window((0, 2), overdue=4, due=()), 0, {"low": 2, "high": 2}),
        (_window((0, 2), overdue=0, due=(0, 4)), 4, {"low": 0, "high": 0}),
        (_window((0, 4), (3, 0), overdue=3, due=(0, 0, 2)), 5, {"low": 0, "high": 1}),
    ],
)
def test_no_deadlines_in_window_even_with_closures(counts, not_yet_due, remaining):
    report = review_delay(counts)
    assert report["matured"] == 0
    assert report["not_yet_due"] == not_yet_due
    assert report["on_time"] == report["missed"] == {"low": 0, "high": 0}
    assert report["opening_overdue_remaining"] == report["overdue_at_end"] == remaining
    assert report["required_on_time"] is None
    assert report["target_status"] == "no_matured"


def test_opening_cases_are_available_before_their_deadlines_even_beyond_the_window():
    # At t=0, close both due now to achieve four timely closes. Alternatively
    # close one due at t=3 and one due at t=2, then both expired cases late.
    counts = _window((0, 2), (0, 1), (0, 1), overdue=0, due=(2, 0, 2, 1))
    report = review_delay(counts)
    assert report["opening"] == 5
    assert report["arrived"] == 0
    assert report["closed"] == report["matured"] == 4
    assert report["open"] == report["not_yet_due"] == 1
    assert report["on_time"] == {"low": 1, "high": 4}
    assert report["missed"] == {"low": 0, "high": 3}
    assert report["opening_overdue_remaining"] == {"low": 0, "high": 0}
    assert report["overdue_at_end"] == {"low": 0, "high": 1}


def test_early_closes_force_both_backlog_upper_bounds_below_final_totals():
    # At t=0 only one opening case can survive. The t=1 arrivals also mature,
    # but the fourth close must come from the seven cases due by the end.
    # Only the last close can use a not-yet-due arrival.
    report = review_delay(_window((0, 3), (3, 1), (0, 0), (3, 1), overdue=3))
    assert report["open"] == 5
    assert report["matured"] == 4
    assert report["not_yet_due"] == 3
    assert report["on_time"] == {"low": 0, "high": 2}
    assert report["missed"] == {"low": 2, "high": 4}
    assert report["opening_overdue_remaining"] == {"low": 0, "high": 1}
    assert report["overdue_at_end"] == {"low": 2, "high": 3}


def test_expired_opening_batches_can_be_missed_but_no_longer_open():
    # Only the close at t=1 can be timely, and only for the case due then.
    report = review_delay(_window((0, 0), (0, 1), (0, 4), due=(3, 1)))
    assert report["matured"] == 4
    assert report["on_time"] == {"low": 0, "high": 1}
    assert report["missed"] == {"low": 3, "high": 4}
    assert report["open"] == 0
    assert report["opening_overdue_remaining"] == report["overdue_at_end"] == {"low": 0, "high": 0}
    assert report["target_status"] == "missed"


def test_maximum_horizon_and_billion_cases_on_opposite_sides_of_last_deadline():
    # The last opening batch expires one period before the new batch is due.
    periods = [(400_000_000, 0)] + [(0, 0)] * 3658 + [(0, 1_000_000_000)]
    due = [0] * 3658 + [599_999_999]
    report = review_delay(_window(*periods, due=due, target_bps=4000))
    assert report["periods"] == 3660
    assert report["within"] == 3659
    assert report["opening"] == 600_000_000
    assert report["arrived"] == 400_000_000
    assert report["closed"] == 1_000_000_000
    assert report["open"] == report["not_yet_due"] == 0
    assert report["matured"] == 999_999_999
    assert report["on_time"] == {"low": 400_000_000, "high": 400_000_000}
    assert report["missed"] == {"low": 599_999_999, "high": 599_999_999}
    assert report["required_on_time"] == 400_000_000
    assert report["target_status"] == "met"


def test_later_arrivals_cannot_cover_a_deficit_after_opening_cases_are_used_up():
    counts = _window((1, 2), (0, 2), (1, 0))
    original = deepcopy(counts)
    with pytest.raises(ValueError):
        review_delay(counts)
    assert counts == original


@pytest.mark.parametrize(
    "counts",
    [
        _window(),
        _window(*([(0, 0)] * 3661)),
        _window((0, 0), due=[0] * 3660),
        dict(_window((0, 0), due=()), within=-1),
        _window((1, 0), target_bps=0),
        _window((1, 0), target_bps=10_001),
        _window((1, 0), overdue=0, due=()),
        _window((1, 0), overdue=0, due=(0, 0)),
        _window((0, 0), overdue=-1, due=(2,)),
        _window((0, 0), due=(1, -1)),
        _window((-1, 0)),
        _window((0, 1), (0, -1)),
        _window((0, 0), overdue=1_000_000_001, due=()),
        _window((0, 0), overdue=0, due=(0, 1_000_000_001)),
        _window((0, 0), overdue=1, due=(500_000_000, 500_000_000)),
        _window((0, 0), overdue=0, due=(500_000_000, 500_000_001)),
        _window((999_999_998, 1_000_000_000), (1, 0)),
        _window((999_999_998, 1_000_000_001)),
    ],
)
def test_invalid_ranges_or_combined_case_limit(counts):
    with pytest.raises(ValueError):
        review_delay(counts)


class _Count(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None])
@pytest.mark.parametrize(
    "key", ["within", "target_bps", "opening_overdue", "opening_due", "arrived", "closed"]
)
def test_all_counts_and_policy_values_require_plain_integers(key, bad):
    counts = _window((1, 0), (1, 1))
    if key == "opening_due":
        counts[key][0] = bad
    elif key in counts:
        counts[key] = bad
    else:
        counts["periods"][1][key] = bad
    with pytest.raises(ValueError):
        review_delay(counts)


@pytest.mark.parametrize(
    "key",
    [
        "schema",
        "within",
        "target_bps",
        "opening_overdue",
        "opening_due",
        "periods",
        "arrived",
        "closed",
    ],
)
def test_missing_fields(key):
    counts = _window((1, 0), (1, 0))
    obj = counts if key in counts else counts["periods"][1]
    del obj[key]
    with pytest.raises(ValueError):
        review_delay(counts)


class _BatchList(list):
    pass


class _Schema(str):
    pass


@pytest.mark.parametrize(
    "counts",
    [
        OrderedDict(_window((1, 0))),
        dict(_window((1, 0)), schema=_Schema("lure-review-window-counts-v1")),
        dict(_window((1, 0)), schema="lure-review-window-counts-v2"),
        dict(_window((1, 0)), schema="lure-review-counts-v1"),
        dict(_window((1, 0)), opening=2),
        dict(_window((1, 0)), opening_due=None),
        dict(_window((1, 0)), opening_due=(1,)),
        dict(_window((1, 0)), opening_due=_BatchList([1])),
        dict(_window((1, 0)), opening_due=[]),
        dict(_window((1, 0)), opening_due=[1, 0]),
        dict(_window((1, 0)), within=0),
        dict(_window((1, 0), due=(1, 0)), opening_due=[1]),
        dict(_window(), periods=None),
        dict(_window(), periods=({"arrived": 1, "closed": 0},)),
        dict(_window(), periods=_BatchList([{"arrived": 1, "closed": 0}])),
        dict(_window(), periods=[None]),
        dict(_window(), periods=[OrderedDict(arrived=1, closed=0)]),
        dict(_window(), periods=[{"arrived": 1, "closed": 0, "opening": 2}]),
    ],
)
def test_window_requires_exact_schema_and_one_due_bucket_per_delay_period(counts):
    with pytest.raises(ValueError):
        review_delay(counts)
