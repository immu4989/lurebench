"""Exact checks for fixed-size random samples without replacement."""

from fractions import Fraction
from itertools import combinations
from math import comb

import pytest

from lurebench.finite_audit import audit_bound, minimum_clean_sample, upper_total

CONFIDENCES = (1, 2500, 5000, 6667, 9000, 9500, 9999)


def test_exact_tail_ties_are_excluded():
    # Of 20 triples from six items with three events, one is clean and
    # nine contain one event. Both 1/20 and 10/20 are exact cutoffs.
    assert upper_total(6, 3, 0) == 2
    assert upper_total(6, 3, 0, 9501) == 3
    assert minimum_clean_sample(6, 2) == 3
    assert minimum_clean_sample(6, 2, 9501) == 4
    assert upper_total(6, 3, 1, 5000) == 2
    assert upper_total(6, 3, 1, 5001) == 3


@pytest.mark.parametrize("population", range(1, 10))
@pytest.mark.parametrize("confidence_bps", CONFIDENCES)
def test_exact_inversion_and_coverage_of_every_small_sample(population, confidence_bps):
    alpha = Fraction(10_000 - confidence_bps, 10_000)
    for n in range(1, population + 1):
        # Label the first K items as events. Each subset occurs once, even
        # when several subsets give the same observed count.
        draws = list(combinations(range(population), n))
        observations = [
            [sum(item < k for item in draw) for draw in draws]
            for k in range(population + 1)
        ]
        bounds = [upper_total(population, n, x, confidence_bps) for x in range(n + 1)]
        for x, bound in enumerate(bounds):
            expected = max(
                k for k, counts in enumerate(observations)
                if Fraction(sum(y <= x for y in counts), len(draws)) > alpha
            )
            assert type(bound) is int
            assert bound == expected, (n, x)

        for k, counts in enumerate(observations):
            misses = sum(bounds[y] < k for y in counts)
            assert Fraction(misses, len(draws)) <= alpha, (n, k)


@pytest.mark.parametrize("confidence_bps", CONFIDENCES)
def test_planner_finds_first_clean_sample_for_every_small_cap(confidence_bps):
    alpha = Fraction(10_000 - confidence_bps, 10_000)
    for population in range(1, 13):
        assert minimum_clean_sample(population, population, confidence_bps) == 1
        for cap in range(population):
            # At cap + 1 events the clean subsets use only the other items.
            expected = next(
                n for n in range(1, population + 1)
                if Fraction(comb(population - cap - 1, n), comb(population, n)) <= alpha
            )
            planned = minimum_clean_sample(population, cap, confidence_bps)
            assert type(planned) is int
            assert planned == expected, (population, cap)


def test_audit_counts_all_unresolved_as_possible_and_keeps_population_denominator():
    # Exact 90% bounds for 0..5 possible events among the 252 five-item subsets.
    for possible, upper in enumerate((2, 5, 6, 8, 9, 10)):
        for confirmed in range(possible + 1):
            unresolved = possible - confirmed
            result = audit_bound(10, 5, confirmed, unresolved, confidence_bps=9000)
            assert result == {
                "schema": "lurebench-finite-audit-v1",
                "population": 10,
                "sample": 5,
                "confirmed": confirmed,
                "unresolved": unresolved,
                "cleared": 5 - possible,
                "possible": possible,
                "confidence_bps": 9000,
                "upper_total": upper,
                "upper_fraction": {"numerator": upper, "denominator": 10},
            }
            assert type(result) is dict
            assert type(result["upper_fraction"]) is dict
            assert all(type(v) is int for v in result["upper_fraction"].values())
            numeric = result.keys() - {"schema", "upper_fraction"}
            assert all(type(result[key]) is int for key in numeric)


def test_default_confidence_and_census_include_sampled_events():
    result = audit_bound(10, 5, 1, 1)
    assert result["confidence_bps"] == 9500
    assert result["upper_total"] == 7
    assert audit_bound(10, 10, 3, 2)["upper_fraction"] == {"numerator": 5, "denominator": 10}


def test_population_limit_sparse_audit_and_planning():
    assert upper_total(10_000, 300, 0) == 97
    assert upper_total(10_000, 300, 3) == 254
    assert minimum_clean_sample(10_000, 100) == 291
    assert upper_total(10_000, 290, 0) == 101
    assert upper_total(10_000, 291, 0) == 100


def test_population_limit_dense_exact_tie():
    # With 5,000 events, exchanging events and non-events pairs each
    # 4,999-item sample below half with one above half. No draw can tie.
    assert upper_total(10_000, 4999, 2499, 5000) == 4999


def test_population_limit_single_item_ties_and_census():
    # A single event is missed by exactly 1 in 10,000 near-census samples.
    assert minimum_clean_sample(10_000, 0, 9999) == 9999
    assert upper_total(10_000, 9999, 0, 9999) == 0
    assert upper_total(10_000, 1, 0, 1) == 0
    assert upper_total(10_000, 1, 0, 9999) == 9998
    assert upper_total(10_000, 10_000, 4321) == 4321
    assert audit_bound(10_000, 10_000, 0, 10_000)["upper_total"] == 10_000


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _IntSubclass(1), 1.0, "1", None])
@pytest.mark.parametrize("operation,args", [
    (upper_total, (5, 1, 0, 9500)),
    (minimum_clean_sample, (5, 1, 9500)),
    (audit_bound, (5, 1, 0, 0, 9500)),
])
def test_every_argument_requires_a_plain_int(operation, args, bad):
    # Replacing any one argument with the plain integer 1 would be valid.
    for index in range(len(args)):
        with pytest.raises(ValueError):
            operation(*args[:index], bad, *args[index + 1:])


@pytest.mark.parametrize("population,bps", [(0, 9500), (10_001, 9500), (5, 0), (5, 10_000)])
def test_invalid_population_or_confidence(population, bps):
    with pytest.raises(ValueError):
        upper_total(population, 1, 0, bps)
    with pytest.raises(ValueError):
        minimum_clean_sample(population, 0, bps)
    with pytest.raises(ValueError):
        audit_bound(population, 1, 0, 0, bps)


@pytest.mark.parametrize("sample", [-1, 0, 6])
def test_invalid_sample(sample):
    with pytest.raises(ValueError):
        upper_total(5, sample, 0)
    with pytest.raises(ValueError):
        audit_bound(5, sample, 0, 0)


@pytest.mark.parametrize("count", [-1, 4])
def test_count_outside_sample_or_population(count):
    with pytest.raises(ValueError):
        upper_total(5, 3, count)
    with pytest.raises(ValueError):
        minimum_clean_sample(3, count)


@pytest.mark.parametrize("confirmed,unresolved", [(-1, 1), (1, -1), (4, 0), (0, 4), (2, 2)])
def test_invalid_label_counts(confirmed, unresolved):
    with pytest.raises(ValueError):
        audit_bound(5, 3, confirmed, unresolved)
