"""Exact checks for one direction of a pre-draw referral shift."""

from itertools import combinations

import pytest

from lurebench.finite_audit import upper_total
from lurebench.shift_width import _limits, _worst


def _endpoints(population, sample, tail_bps):
    # Count both tails in fraud units, without deriving one from the other.
    low = [population] * (sample + 1)
    high = [0] * (sample + 1)
    for total in range(population + 1):
        labels = (1,) * total + (0,) * (population - total)
        draws = [sum(draw) for draw in combinations(labels, sample)]
        threshold = (10_000 - tail_bps) * len(draws)
        for x in range(sample + 1):
            if 10_000 * sum(found >= x for found in draws) > threshold:
                low[x] = min(low[x], total)
            if 10_000 * sum(found <= x for found in draws) > threshold:
                high[x] = max(high[x], total)
    return low, high


@pytest.mark.parametrize("tail_bps", [7501, 8000, 8001, 9875, 9999])
def test_all_small_draws_and_review_patterns(tail_bps):
    for population in range(11):
        for sample in range(population + 1):
            low, high = _endpoints(population, sample, tail_bps)
            limits = _limits(population, sample, tail_bps)
            assert limits == high, (population, sample)
            assert all(type(x) is int for x in limits)
            for reserve in range(population + 1):
                expected = max(
                    high[confirmed + unresolved] - low[confirmed]
                    for unresolved in range(min(reserve, sample) + 1)
                    for confirmed in range(sample - unresolved + 1)
                )
                width = _worst(population, sample, reserve, tail_bps)
                assert type(width) is int
                assert width == expected, (population, sample, reserve)


def test_exact_tail_ties_are_rejected():
    # With two or four frauds, respectively, 4 of 20 triples have <= 0 or
    # <= 1 fraud. Both totals fail at equality and pass one basis point later.
    assert _limits(6, 3, 8000) == [1, 3, 5, 6]
    assert _limits(6, 3, 8001) == [2, 4, 5, 6]
    assert _worst(6, 3, 0, 8000) == 2
    assert _worst(6, 3, 0, 8001) == 3


def test_worst_width_can_rise_and_peak_off_center():
    # For 12 reviews the maxima are at 4 and 8 frauds, not at 6.
    assert [_worst(22, s, 0, 8000) for s in (11, 12, 13)] == [4, 5, 4]


@pytest.mark.parametrize("population,sample,reserve,tail_bps", [
    (1000, 119, 5, 9999),
    (1000, 500, 19, 9875),
    (997, 973, 33, 7501),
])
def test_large_draws_match_finite_audit(population, sample, reserve, tail_bps):
    upper = [upper_total(population, sample, x, tail_bps) for x in range(sample + 1)]
    assert _limits(population, sample, tail_bps) == upper
    expected = max(
        upper[f + reserve] - (population - upper[sample - f])
        for f in range(sample - reserve + 1)
    )
    assert _worst(population, sample, reserve, tail_bps) == expected
