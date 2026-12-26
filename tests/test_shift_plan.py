"""Pre-draw plans checked against all small post-draw referral-shift reports."""

from collections import OrderedDict
from itertools import product

import pytest

from lurebench.referral_shift import referral_shift
from lurebench.shift_plan import plan_shift


def _group(population, capacity, reserve=0):
    return dict(population=population, capacity=capacity, reserve=reserve)


def _assert_types(result):
    # Equality alone would also accept False/True for zero/one and vice versa.
    assert type(result) is dict
    assert type(result["feasible"]) is bool
    counts = ("confidence_bps", "tail_confidence_bps", "max_width", "total_sample", "worst_width")
    for key in counts:
        assert type(result[key]) is int
    for row in (result["added"], result["removed"]):
        assert type(row) is dict and all(type(value) is int for value in row.values())


@pytest.mark.parametrize("target,feasible", [(12, True), (11, False)])
def test_default_plan_at_and_below_best_possible_width(target, feasible):
    # Reviewing seven or eight additions gives width ten. Even when the
    # target is impossible, don't spend an eighth review on that plateau.
    added, removed = _group(18, 8), _group(5, 4, 1)
    result = plan_shift(added=added, removed=removed, max_width=target)
    assert (added, removed) == (_group(18, 8), _group(5, 4, 1))
    assert result == {
        "schema": "lurebench-referral-shift-plan-v1",
        "confidence_bps": 9500,
        "tail_confidence_bps": 9875,
        "max_width": target,
        "feasible": feasible,
        "total_sample": 11,
        "worst_width": 12,
        "added": {**added, "sample": 7, "worst_width": 10},
        "removed": {**removed, "sample": 4, "worst_width": 2},
    }
    _assert_types(result)


@pytest.mark.parametrize("population,target", [(0, 0), (0, 2000), (1000, 2000)])
def test_zero_reviews_for_empty_or_loose_targets(population, target):
    group = _group(population, population, population)
    result = plan_shift(group, group, max_width=target, confidence_bps=9996)
    _assert_types(result)
    assert result["feasible"] is True
    assert result["tail_confidence_bps"] == 9999
    assert result["total_sample"] == 0
    assert result["worst_width"] == 2 * population
    assert result["added"] == result["removed"] == {
        **group, "sample": 0, "worst_width": population,
    }


def _reviews(group, sample):
    # Include every missing count, not just the maximum allowed.
    for unresolved in range(min(sample, group["reserve"]) + 1):
        for confirmed in range(sample - unresolved + 1):
            yield dict(population=group["population"], sample=sample,
                       confirmed=confirmed, unresolved=unresolved)


def _width(interval):
    return interval["high"] - interval["low"]


def _plans(added, removed, confidence):
    changes = ("fraud_referred", "legitimate_referred", "missed_fraud")
    for sa, sr in product(range(added["capacity"] + 1), range(removed["capacity"] + 1)):
        width = wa = wr = 0
        for a, r in product(_reviews(added, sa), _reviews(removed, sr)):
            # One unchanged case keeps the old API valid even for two empty groups.
            report = referral_shift(a, r, both=1, neither=0, confidence_bps=confidence)
            wa = max(wa, _width(report["added"]["fraud"]))
            wr = max(wr, _width(report["removed"]["fraud"]))
            width = max(width, *(_width(report["delta"][key]) for key in changes))
        yield sa + sr, width, sa, sr, wa, wr


def _check_all_targets(added, removed, confidence):
    plans = list(_plans(added, removed, confidence))
    for target in range(added["population"] + removed["population"] + 1):
        feasible = [p for p in plans if p[1] <= target]
        best = min(feasible) if feasible else min(plans, key=lambda p: (p[1], p[0], p[2]))
        total, width, sa, sr, wa, wr = best
        expected = {
            "schema": "lurebench-referral-shift-plan-v1",
            "confidence_bps": confidence,
            "tail_confidence_bps": 10_000 - (10_000 - confidence) // 4,
            "max_width": target,
            "feasible": bool(feasible),
            "total_sample": total,
            "worst_width": width,
            "added": {**added, "sample": sa, "worst_width": wa},
            "removed": {**removed, "sample": sr, "worst_width": wr},
        }
        result = plan_shift(added, removed, max_width=target, confidence_bps=confidence)
        assert result == expected, (added, removed, confidence, target)
        _assert_types(result)


def test_every_small_population_capacity_reserve_and_target():
    groups = [
        _group(n, c, r)
        for n in range(4)
        for c, r in product(range(n + 1), repeat=2)
    ]
    for added, removed in product(groups, repeat=2):
        _check_all_targets(added, removed, 9500)


@pytest.mark.parametrize("added,removed,confidence", [
    # Target eight: (1, 0) is tighter than (0, 1); for equal widths prefer (0, 1).
    (_group(5, 5), _group(4, 4), 1),
    (_group(5, 5), _group(5, 5), 1),
    # At seven reviews width is six, but at eight it rises to seven.
    (_group(23, 8), _group(0, 0), 1),
    (_group(4, 4, 1), _group(23, 8), 1),
    # At six of twelve and two unresolved, the worst split is off-center.
    (_group(8, 5, 1), _group(12, 6, 2), 1),
    # 3/240 is exactly the 125 bps cutoff, but exceeds 124 bps.
    (_group(240, 3, 1), _group(0, 0), 9500),
    (_group(240, 3, 1), _group(0, 0), 9501),
    (_group(7, 3, 5), _group(6, 6, 1), 9996),
])
def test_all_targets_with_discrete_tails_and_ties(added, removed, confidence):
    _check_all_targets(added, removed, confidence)


def test_max_width_required_and_options_keyword_only():
    empty = _group(0, 0)
    with pytest.raises(TypeError):
        plan_shift(empty, empty)
    with pytest.raises(TypeError):
        plan_shift(empty, empty, 0)
    with pytest.raises(TypeError):
        plan_shift(empty, empty, 0, 9500)


def _reject_either_group(bad):
    with pytest.raises(ValueError):
        plan_shift(bad, _group(0, 0), max_width=2000)
    with pytest.raises(ValueError):
        plan_shift(_group(0, 0), bad, max_width=2000)


def test_groups_must_be_plain_dicts_with_exact_keys():
    group = _group(3, 2, 1)
    for bad in (None, list(group.items()), OrderedDict(group), {**group, "sample": 1}):
        _reject_either_group(bad)
    for field in group:
        _reject_either_group({k: v for k, v in group.items() if k != field})


class _Count(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None])
def test_all_numeric_arguments_require_plain_ints(bad):
    group = _group(1, 1, 1)
    for field in group:
        _reject_either_group({**group, field: bad})
    with pytest.raises(ValueError):
        plan_shift(group, group, max_width=bad)
    with pytest.raises(ValueError):
        plan_shift(group, group, max_width=1, confidence_bps=bad)


@pytest.mark.parametrize("bad", [
    _group(-1, 0), _group(1001, 0), _group(3, -1), _group(3, 4),
    _group(3, 2, -1), _group(3, 2, 4), _group(0, 1), _group(0, 0, 1),
])
def test_invalid_counts_even_with_loose_target(bad):
    _reject_either_group(bad)


@pytest.mark.parametrize("target,confidence", [(-1, 9500), (2001, 9500), (0, 0), (0, 9997)])
def test_invalid_options_even_without_changes(target, confidence):
    with pytest.raises(ValueError):
        plan_shift(_group(0, 0), _group(0, 0), max_width=target, confidence_bps=confidence)
