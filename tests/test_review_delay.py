"""Hand-worked deadlines and the public contract for aggregate review counts."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.review_delay import review_delay


def _counts(*periods, within=1, target_bps=7500):
    return {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": target_bps,
        "periods": [{"arrived": a, "closed": c} for a, c in periods],
    }


def test_sharp_bounds_and_exact_report_without_mutating_counts():
    counts = _counts((2, 0), (2, 1), (0, 2))
    original = deepcopy(counts)
    report = review_delay(counts)
    assert counts == original
    # The first close is timely either way. The last two can both be from
    # period 0 (late) or both from period 1 (exactly on the deadline).
    assert report == {
        "schema": "lure-review-delay-v1",
        "periods": 3,
        "within": 1,
        "target_bps": 7500,
        "arrived": 4,
        "closed": 3,
        "open": 1,
        "matured": 4,
        "not_yet_due": 0,
        "on_time": {"low": 1, "high": 3},
        "missed": {"low": 1, "high": 3},
        "required_on_time": 3,
        "target_status": "indeterminate",
    }
    assert type(report) is dict
    for key in ("on_time", "missed"):
        assert type(report[key]) is dict
        assert all(type(value) is int for value in report[key].values())
    for key in report.keys() - {"schema", "on_time", "missed", "target_status"}:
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
def test_zero_window_and_target_rounding_at_both_bounds(target_bps, required, status):
    # At most one of the two final closes can come from the previous period.
    counts = _counts((2, 1), (2, 2), within=0, target_bps=target_bps)
    report = review_delay(counts)
    assert report["matured"] == 4
    assert report["on_time"] == {"low": 2, "high": 3}
    assert report["missed"] == {"low": 1, "high": 2}
    assert report["required_on_time"] == required
    assert report["target_status"] == status


def test_early_and_deadline_closes_count_but_late_and_still_open_are_missed():
    report = review_delay(_counts((5, 1), (0, 2), (0, 1)))
    assert report["closed"] == 4
    assert report["open"] == 1
    assert report["matured"] == 5
    assert report["on_time"] == {"low": 3, "high": 3}
    assert report["missed"] == {"low": 2, "high": 2}
    assert report["required_on_time"] == 4
    assert report["target_status"] == "missed"


@pytest.mark.parametrize("recent_closed", [0, 3])
def test_arrivals_after_maturity_cutoff_are_excluded_even_if_closed(recent_closed):
    report = review_delay(_counts((1, 1), (0, 0), (3, recent_closed)))
    assert report["arrived"] == 4
    assert report["closed"] == 1 + recent_closed
    assert report["open"] == 3 - recent_closed
    assert report["matured"] == 1
    assert report["not_yet_due"] == 3
    assert report["on_time"] == {"low": 1, "high": 1}
    assert report["missed"] == {"low": 0, "high": 0}
    assert report["required_on_time"] == 1
    assert report["target_status"] == "met"


def test_recent_arrivals_can_absorb_closes_on_the_last_deadline():
    report = review_delay(_counts((2, 0), (0, 0), (2, 3), within=2))
    assert report["matured"] == report["not_yet_due"] == 2
    assert report["on_time"] == {"low": 1, "high": 2}
    assert report["missed"] == {"low": 0, "high": 1}
    assert report["required_on_time"] == 2
    assert report["target_status"] == "indeterminate"


def test_empty_period_advances_deadline_even_without_any_closes():
    report = review_delay(_counts((2, 0), (0, 0), target_bps=1))
    assert report["open"] == report["matured"] == 2
    assert report["on_time"] == {"low": 0, "high": 0}
    assert report["missed"] == {"low": 2, "high": 2}
    assert report["required_on_time"] == 1
    assert report["target_status"] == "missed"


@pytest.mark.parametrize("counts", [_counts((2, 1)), _counts((0, 0), (0, 0), (2, 1))])
def test_no_matured_arrivals_has_no_target_even_with_a_close(counts):
    report = review_delay(counts)
    assert report["matured"] == 0
    assert report["not_yet_due"] == 2
    assert report["on_time"] == report["missed"] == {"low": 0, "high": 0}
    assert report["required_on_time"] is None
    assert report["target_status"] == "no_matured"


def test_maximum_periods_window_and_counts_on_inclusive_deadline():
    billion = 1_000_000_000
    periods = [(billion, 0)] + [(0, 0)] * 3658 + [(0, billion)]
    report = review_delay(_counts(*periods, within=3659, target_bps=10_000))
    assert report["periods"] == 3660
    assert report["arrived"] == report["closed"] == report["matured"] == billion
    assert report["on_time"] == {"low": billion, "high": billion}
    assert report["missed"] == {"low": 0, "high": 0}
    assert report["required_on_time"] == billion
    assert report["target_status"] == "met"


def test_single_period_one_case_short_of_large_fractional_target():
    report = review_delay(_counts((999_999_999, 599_999_999), within=0, target_bps=6000))
    assert report["on_time"] == {"low": 599_999_999, "high": 599_999_999}
    assert report["missed"] == {"low": 400_000_000, "high": 400_000_000}
    assert report["required_on_time"] == 600_000_000
    assert report["target_status"] == "missed"


def test_invalid_prefix_cannot_be_repaired_by_later_arrivals():
    counts = _counts((2, 1), (0, 2), (1, 0))
    original = deepcopy(counts)
    with pytest.raises(ValueError):
        review_delay(counts)
    assert counts == original


@pytest.mark.parametrize(
    "periods",
    [
        [],
        [(1, 0)] + [(0, 0)] * 3660,
        [(0, 0), (0, 0)],
        [(0, 1), (1, 0)],
        [(2, 0), (-1, 0)],
        [(1, 1), (0, -1)],
        [(1_000_000_001, 0)],
        [(1_000_000_000, 0), (0, 1_000_000_001)],
        [(1_000_000_000, 1_000_000_000), (1, 0)],
    ],
)
def test_invalid_periods_or_totals(periods):
    with pytest.raises(ValueError):
        review_delay(_counts(*periods))


@pytest.mark.parametrize("within,target_bps", [(-1, 1), (3660, 1), (0, 0), (0, 10_001)])
def test_invalid_window_or_target(within, target_bps):
    with pytest.raises(ValueError):
        review_delay(_counts((1, 0), within=within, target_bps=target_bps))


class _Count(int):
    pass


@pytest.mark.parametrize("key", ["within", "target_bps", "arrived", "closed"])
@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None])
def test_numbers_must_be_plain_integers(key, bad):
    counts = _counts((1, 0), (1, 0))
    obj = counts if key in counts else counts["periods"][1]
    obj[key] = bad
    with pytest.raises(ValueError):
        review_delay(counts)


@pytest.mark.parametrize("key", ["schema", "within", "target_bps", "periods", "arrived", "closed"])
def test_missing_keys(key):
    counts = _counts((1, 0), (1, 0))
    obj = counts if key in counts else counts["periods"][1]
    del obj[key]
    with pytest.raises(ValueError):
        review_delay(counts)


class _Periods(list):
    pass


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        OrderedDict(_counts((1, 0))),
        dict(_counts((1, 0)), schema="lure-review-counts-v2"),
        dict(_counts((1, 0)), carry_in=0),
        dict(_counts(), periods=None),
        dict(_counts(), periods=({"arrived": 1, "closed": 0},)),
        dict(_counts(), periods=_Periods([{"arrived": 1, "closed": 0}])),
        dict(_counts(), periods=[None]),
        dict(_counts(), periods=[[1, 0]]),
        dict(_counts(), periods=[OrderedDict(arrived=1, closed=0)]),
        dict(_counts(), periods=[{"arrived": 1, "closed": 0, "open": 1}]),
    ],
)
def test_requires_exact_input_schema(bad):
    with pytest.raises(ValueError):
        review_delay(bad)
