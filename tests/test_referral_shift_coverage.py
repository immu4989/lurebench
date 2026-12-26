"""Exact paired sampling coverage, with no probability model for missing reviews."""

from collections import Counter
from functools import cache, lru_cache
from itertools import combinations, product

import pytest

from lurebench.referral_shift import referral_shift


def _group(population, sample, confirmed, unresolved):
    return {
        "population": population, "sample": sample,
        "confirmed": confirmed, "unresolved": unresolved,
    }


@lru_cache(maxsize=512)
def _report(added, removed, confidence):
    return referral_shift(
        _group(*added), _group(*removed), both=2, neither=3, confidence_bps=confidence,
    )


@cache
def _draws(population, sample, fraud):
    # Relabel fixed cases so the first 'fraud' positions are positive. Keep
    # repeated counts: distinct subsets, not distinct counts, are equiprobable.
    labels = (1,) * fraud + (0,) * (population - fraud)
    return tuple(sum(draw) for draw in combinations(labels, sample))


@cache
def _reviews(population, sample, found):
    # Every subset of either truth class may be missing or disputed.
    return tuple(
        (population, sample, confirmed, sample - confirmed - cleared)
        for confirmed in range(found + 1)
        for cleared in range(sample - found + 1)
    )


def _contains(interval, truth):
    return interval["low"] <= truth <= interval["high"]


def _covers(report, a, r, fraud_a, fraud_r):
    delta = report["delta"]
    return (
        _contains(report["added"]["fraud"], fraud_a)
        and _contains(report["removed"]["fraud"], fraud_r)
        and delta["referrals"] == a - r
        and _contains(delta["fraud_referred"], fraud_a - fraud_r)
        and _contains(delta["legitimate_referred"], (a - fraud_a) - (r - fraud_r))
        and _contains(delta["missed_fraud"], fraud_r - fraud_a)
    )


def _joint_counts(added, removed, draw_pairs, confidence):
    a, sa, fraud_a = added
    r, sr, fraud_r = removed
    weights = Counter(draw_pairs)
    covered = 0
    for (x, y), weight in weights.items():
        # An adversary may choose both review patterns after seeing both draws.
        # Credit a draw pair only if every pattern covers all truths together.
        if all(
            _covers(_report(left, right, confidence), a, r, fraud_a, fraud_r)
            for left, right in product(_reviews(a, sa, x), _reviews(r, sr, y))
        ):
            covered += weight
    return covered, weights.total()


@pytest.mark.parametrize("confidence", [3331, 5999])
def test_every_small_pair_has_joint_coverage_under_worst_missingness(confidence):
    # Include empty, unsampled and census groups. At 5999 the 1/10 tails
    # for samples of two from five hit the exact rejection threshold.
    floor = 10_000 - 4 * ((10_000 - confidence) // 4)
    designs = [(n, s) for n in range(6) for s in range(n + 1)]
    for (a, sa), (r, sr) in product(designs, repeat=2):
        for fraud_a, fraud_r in product(range(a + 1), range(r + 1)):
            added, removed = (a, sa, fraud_a), (r, sr, fraud_r)
            pairs = product(_draws(*added), _draws(*removed))
            covered, total = _joint_counts(added, removed, pairs, confidence)
            assert 10_000 * covered >= floor * total, (added, removed, covered, total)


def test_disjoint_tail_failures_attain_floor_with_dependent_draws():
    # With three frauds in six, the first and last of 20 triples are the
    # two extremes. Rotate one uniform draw so the four failures are disjoint.
    design = (6, 3, 3)
    draws = _draws(*design)
    coupled = zip(draws, draws[10:] + draws[:10], strict=True)
    assert _joint_counts(design, design, coupled, 8000) == (16, 20)
    assert _joint_counts(design, design, product(draws, repeat=2), 8000) == (324, 400)


def test_joint_coverage_at_default_confidence_with_nonzero_misses():
    # Only the all-fraud added draw and the all-benign removed draw miss.
    added, removed = (9, 4, 4), (9, 4, 5)
    pairs = product(_draws(*added), _draws(*removed))
    assert _joint_counts(added, removed, pairs, 9500) == (125**2, 126**2)


def _retained_totals(group, spend):
    population, sample, confirmed, unresolved = group
    retained = []
    for fraud in range(population + 1):
        draws = _draws(population, sample, fraud)
        # Test both tails directly in fraud counts, including exact ties.
        at_least = sum(x >= confirmed for x in draws)
        at_most = sum(x <= confirmed + unresolved for x in draws)
        if 10_000 * min(at_least, at_most) > spend * len(draws):
            retained.append(fraud)
    return retained


def _range(values):
    return {"low": min(values), "high": max(values)}


@pytest.mark.parametrize("confidence,spend", [
    (1, 2499), (5999, 1000), (8000, 500), (8001, 499),
    (9500, 125), (9501, 124), (9996, 1),
])
@pytest.mark.parametrize("added,removed", [
    ((0, 0, 0, 0), (5, 2, 0, 0)),
    ((6, 3, 3, 0), (4, 0, 0, 0)),
    ((6, 3, 0, 0), (6, 3, 3, 0)),
    ((7, 4, 1, 2), (5, 2, 1, 1)),
    ((9, 4, 4, 0), (10, 5, 0, 1)),
    # Even with one unresolved on each side, 7/924 falls below 125 bps.
    ((12, 6, 5, 1), (12, 6, 0, 1)),
    ((8, 4, 0, 4), (6, 6, 2, 3)),
])
def test_four_tails_and_signed_projections_by_subset_enumeration(added, removed, confidence, spend):
    report = _report(added, removed, confidence)
    assert report["tail_confidence_bps"] == 10_000 - spend
    assert report["coverage_floor_bps"] == 10_000 - 4 * spend
    left = _retained_totals(added, spend)
    right = _retained_totals(removed, spend)
    assert report["added"]["fraud"] == _range(left)
    assert report["removed"]["fraud"] == _range(right)

    a, r = added[0], removed[0]
    pairs = list(product(left, right))
    assert report["delta"] == {
        "referrals": a - r,
        "fraud_referred": _range([x - y for x, y in pairs]),
        "legitimate_referred": _range([(a - x) - (r - y) for x, y in pairs]),
        "missed_fraud": _range([y - x for x, y in pairs]),
    }
