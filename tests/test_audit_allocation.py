"""Public contract for planning fixed-reserve reviews before any draws."""

from collections import OrderedDict
from copy import deepcopy

import pytest

from lurebench.audit_allocation import allocate_reviews
from lurebench.audit_family import family_budget


def _site(population, capacity, reserve=0):
    return dict(population=population, capacity=capacity, reserve=reserve)


def test_default_plan_breaks_ties_in_site_order_without_mutation():
    sites = [_site(10, 8, 1), _site(4, 4)]
    original = deepcopy(sites)
    result = allocate_reviews(sites, max_total=6)
    assert sites == original
    assert type(result) is dict
    assert result["feasible"] is True
    for key in ("max_total", "capacity_upper_total", "minimum_reviews", "projected_upper_total"):
        assert type(result[key]) is int
    # (6, 2) also costs eight reviews, but (5, 3) comes first.
    assert result == {
        "schema": "lurebench-audit-allocation-v1",
        "budget": family_budget(2),
        "max_total": 6,
        "feasible": True,
        "capacity_upper_total": 3,
        "minimum_reviews": 8,
        "projected_upper_total": 6,
        "sites": [
            {**original[0], "sample": 5, "upper_total": 5},
            {**original[1], "sample": 3, "upper_total": 1},
        ],
    }
    for row in result["sites"]:
        assert type(row) is dict and all(type(v) is int for v in row.values())


def test_infeasible_at_capacity_returns_no_partial_plan():
    sites = [_site(10, 8, 1), _site(4, 4)]
    original = deepcopy(sites)
    result = allocate_reviews(sites, 2)
    assert sites == original
    assert result["feasible"] is False
    assert result == {
        "schema": "lurebench-audit-allocation-v1",
        "budget": family_budget(2),
        "max_total": 2,
        "feasible": False,
        "capacity_upper_total": 3,
        "minimum_reviews": None,
        "projected_upper_total": None,
        "sites": [],
    }


def test_loose_target_still_requires_the_full_reserve_and_a_positive_sample():
    sites = [_site(12, 12, 10), _site(1, 1)]
    result = allocate_reviews(sites, 13, confidence_bps=1)
    assert result["budget"] == family_budget(2, 1)
    assert result["minimum_reviews"] == 11
    assert result["projected_upper_total"] == 12
    assert result["capacity_upper_total"] == 10
    assert [row["sample"] for row in result["sites"]] == [10, 1]


def test_max_sites_and_reserves_at_one_basis_point_per_site():
    sites = [_site(16, 10, 10) for _ in range(32)]
    result = allocate_reviews(sites, 512, confidence_bps=9968)
    assert result["budget"] == family_budget(32, 9968)
    assert result["minimum_reviews"] == 320
    assert result["capacity_upper_total"] == result["projected_upper_total"] == 512
    assert result["sites"] == [dict(_site(16, 10, 10), sample=10, upper_total=16)] * 32
    with pytest.raises(ValueError):
        allocate_reviews(sites, 512, 9969)


@pytest.mark.parametrize("capacity,cap,sample,upper,at_capacity", [
    (1000, 0, 975, 0, 0),  # Missing one event has probability exactly 250 bps.
    (8, 512, 6, 458, 368),  # A minimum plan can leave slack.
])
def test_large_population_and_positive_sample_floor(capacity, cap, sample, upper, at_capacity):
    sites = [_site(1000, capacity), _site(1, 1)]
    result = allocate_reviews(sites, cap)
    assert result["minimum_reviews"] == sample + 1
    assert result["projected_upper_total"] == upper
    assert result["capacity_upper_total"] == at_capacity
    assert result["sites"] == [
        {**sites[0], "sample": sample, "upper_total": upper},
        {**sites[1], "sample": 1, "upper_total": 0},
    ]


class _Sites(list):
    pass


class _Count(int):
    pass


@pytest.mark.parametrize("sites", [
    None, [], [_site(1, 1)], [_site(1, 1) for _ in range(33)],
    (_site(1, 1), _site(1, 1)), _Sites([_site(1, 1), _site(1, 1)]),
    [_site(1, 1), None], [_site(1, 1), OrderedDict(_site(1, 1))],
])
def test_requires_plain_list_of_two_to_thirty_two_plain_dicts(sites):
    with pytest.raises(ValueError):
        allocate_reviews(sites, 0)


def test_exact_site_keys():
    site = _site(5, 3)
    for key in site:
        with pytest.raises(ValueError):
            allocate_reviews([site, {k: v for k, v in site.items() if k != key}], 1)
    for key in ("sample", "confirmed", "confidence_bps"):
        with pytest.raises(ValueError):
            allocate_reviews([site, {**site, key: 1}], 1)


@pytest.mark.parametrize("bad", [True, False, _Count(1), 1.0, "1", None])
def test_every_number_requires_a_plain_int(bad):
    site = _site(1, 1)
    for key in site:
        with pytest.raises(ValueError):
            allocate_reviews([site, {**site, key: bad}], 1)
    with pytest.raises(ValueError):
        allocate_reviews([site, site], bad)
    with pytest.raises(ValueError):
        allocate_reviews([site, site], 1, bad)


@pytest.mark.parametrize("bad", [
    _site(0, 1), _site(1001, 1), _site(5, 0), _site(5, 6),
    _site(5, 3, -1), _site(5, 3, 4), _site(12, 12, 11),
])
def test_invalid_site_even_if_first_site_already_exceeds_cap(bad):
    with pytest.raises(ValueError):
        allocate_reviews([_site(5, 1, 1), bad], 0)


@pytest.mark.parametrize("cap,confidence", [
    (-1, 9500), (5, 9500), (0, 0), (0, 9999), (0, 10_000),
])
def test_invalid_target_or_family_confidence(cap, confidence):
    with pytest.raises(ValueError):
        allocate_reviews([_site(2, 2), _site(2, 2)], cap, confidence)


def test_target_cannot_exceed_512_even_for_large_populations():
    with pytest.raises(ValueError):
        allocate_reviews([_site(1000, 1), _site(1, 1)], 513)
