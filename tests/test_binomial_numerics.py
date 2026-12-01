"""Independent tail oracles and bounded-memory recurrence regressions."""

import math
import tracemalloc
from decimal import Decimal, localcontext

import pytest

from lurebench.calibration import (
    binomial_cdf,
    binomial_sf,
    clopper_pearson_upper,
    minimum_zero_event_sample,
)


@pytest.mark.parametrize("events,trials", [(40000, 100000), (450000, 1000000)])
def test_underflow_does_not_leave_a_subnormal_plateau(events, trials):
    # The lower tail is below the smallest binary64 number (Chernoff exponent
    # already below -5000 in the second case), not a sum of rounded-up minima.
    assert binomial_cdf(events, trials, .5) == 0.0


def test_cdf_does_not_retain_the_distribution_in_memory():
    tracemalloc.start()
    try:
        result = binomial_cdf(100000, 200000, .5)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert .5 < result < .51
    assert peak < 512 * 1024


@pytest.mark.parametrize("events,trials,p", [
    (0, 1000, .5), (1, 1000, .5), (4, 1000, .5),
    (0, 100, .001), (1, 100, .001), (3, 100, .01),
    (0, 10, 1e-100), (2, 10, .9), (9, 10, .999999),
    (25, 50, .5), (3, 20, .3), (19, 20, .8),
])
def test_tail_matches_independent_decimal_sum(events, trials, p):
    with localcontext() as context:
        context.prec = 100
        probability = Decimal.from_float(p)
        complement = 1 - probability
        expected = float(sum(Decimal(math.comb(trials, k)) * probability ** k
                             * complement ** (trials - k) for k in range(events + 1)))
    assert binomial_cdf(events, trials, p) == pytest.approx(expected, rel=2e-13, abs=0)


@pytest.mark.parametrize("events,trials,p", [
    (100, 100000, .001), (1000, 100000, .01), (50000, 100000, .5),
    (49000, 100000, .5), (99000, 100000, .99),
    (499000, 1000000, .5), (500000, 1000000, .5),
    (20, 1000000, .00001), (1, 10000, .1),
])
def test_large_tail_matches_scipy_oracle(events, trials, p):
    stats = pytest.importorskip("scipy.stats")
    expected = float(stats.binom.cdf(events, trials, p))
    assert binomial_cdf(events, trials, p) == pytest.approx(expected, rel=2e-11, abs=1e-323)


@pytest.mark.parametrize("trials,confidence", [
    (1, .95), (400, .95), (10000000, .99), (400, 1e-20),
    (1, math.nextafter(1., 0.)), (10, math.nextafter(0., 1.)),
])
def test_zero_event_bound_matches_stable_closed_form(trials, confidence):
    expected = -math.expm1(math.log1p(-confidence) / trials)
    bound = clopper_pearson_upper(0, trials, confidence)
    assert bound >= expected
    assert bound <= math.nextafter(expected, math.inf)


def test_zero_event_bound_never_enumerates_a_distribution(monkeypatch):
    import lurebench.calibration as calibration

    monkeypatch.setattr(calibration, "binomial_cdf", lambda *a: pytest.fail("CDF evaluated"))
    assert 0 < calibration.clopper_pearson_upper(0, 10000000, .95) < .000001


@pytest.mark.parametrize("events,trials,confidence", [
    (1, 1000, .95), (10, 1000, .99), (500, 1000, .95),
    (999, 1000, .95), (100, 10000, .999), (1, 100000, .95),
    (50, 100000, .5), (1, 100, math.nextafter(1., 0.)),
])
def test_nonzero_event_bounds_match_independent_beta_quantile(events, trials, confidence):
    stats = pytest.importorskip("scipy.stats")
    expected = float(stats.beta.ppf(confidence, events + 1, trials - events))
    assert clopper_pearson_upper(events, trials, confidence) == pytest.approx(expected, rel=2e-11)


@pytest.mark.parametrize("events,trials,p", [
    (0, 10, 1e-20), (1, 10, 1e-20), (5, 10, 1e-20),
    (9, 10, .01), (99, 100, .5), (5, 20, .3),
    (1, 10, 1e-160), (9, 10, .999999),
])
def test_direct_survival_matches_decimal_not_rounded_cdf(events, trials, p):
    with localcontext() as context:
        context.prec = 100
        probability = Decimal.from_float(p)
        expected = float(sum(
            Decimal(math.comb(trials, k)) * probability ** k
            * (1 - probability) ** (trials - k)
            for k in range(events + 1, trials + 1)
        ))
    assert binomial_sf(events, trials, p) == pytest.approx(expected, rel=2e-13, abs=1e-323)
    if 0 < expected < 1e-17:
        assert binomial_cdf(events, trials, p) == 1.0
        assert binomial_sf(events, trials, p) > 0.0


@pytest.mark.parametrize("events,trials,p,expected", [
    (-1, 0, 0., 1.), (0, 0, 0., 0.), (0, 0, 1., 0.),
    (-1, 10, .5, 1.), (10, 10, .5, 0.), (5, 10, 0., 0.), (5, 10, 1., 1.),
])
def test_survival_endpoints(events, trials, p, expected):
    assert binomial_sf(events, trials, p) == expected


@pytest.mark.parametrize("events,trials,p", [
    (True, 10, .1), (1, True, .1), (1., 10, .1), (0, -1, .1),
    (-2, 10, .1), (11, 10, .1), (1, 10, None), (1, 10, True),
    (1, 10, math.nan), (1, 10, math.inf), (1, 10, -.1), (1, 10, 1.1),
])
def test_survival_rejects_invalid_inputs(events, trials, p):
    with pytest.raises(ValueError):
        binomial_sf(events, trials, p)


@pytest.mark.parametrize("events,trials,confidence", [
    (1, 2, 1e-20), (1, 10000, 1e-20), (5000, 10000, 1e-20),
    (9999, 10000, 1e-20), (1, 10000, 1e-12), (50, 100, 1e-12),
    (99, 100, 1e-6),
])
def test_small_confidence_and_small_quantiles_match_scipy(events, trials, confidence):
    stats = pytest.importorskip("scipy.stats")
    expected = float(stats.beta.ppf(confidence, events + 1, trials - events))
    assert clopper_pearson_upper(events, trials, confidence) == pytest.approx(
        expected, rel=2e-11, abs=0,
    )


@pytest.mark.parametrize("events,trials,confidence", [
    (1, 2, 1e-300), (1, 10, 1e-201), (1, 10, math.ulp(0.0)),
    (5, 10, math.ulp(0.0)), (50, 100, math.ulp(0.0)),
])
def test_extreme_quantiles_against_independent_decimal_inversion(events, trials, confidence):
    # At these extremes the pinned SciPy beta PPF may warn/return a failed root.
    # Use an independent high-precision polynomial and Decimal bisection instead.
    with localcontext() as context:
        context.prec = 100
        target = Decimal.from_float(confidence)
        lower, upper = Decimal(0), Decimal(1)
        coefficients = [(k, Decimal(math.comb(trials, k))) for k in range(events + 1, trials + 1)]
        for _ in range(1200):
            midpoint = (lower + upper) / 2
            tail = sum(coefficient * midpoint ** k * (1 - midpoint) ** (trials - k)
                       for k, coefficient in coefficients)
            if tail < target:
                lower = midpoint
            else:
                upper = midpoint
            if lower and upper - lower < lower * Decimal("1e-60"):
                break
        else:
            pytest.fail("independent Decimal inversion did not converge")
        expected = float(upper)
    assert clopper_pearson_upper(events, trials, confidence) == pytest.approx(
        expected, rel=2e-11, abs=0,
    )


@pytest.mark.parametrize("trials,confidence", [(10, 1e-20), (10000, math.ulp(0.0))])
def test_all_but_one_event_has_independent_closed_form(trials, confidence):
    with localcontext() as context:
        context.prec = 100
        expected = float((Decimal.from_float(confidence).ln() / trials).exp())
    assert clopper_pearson_upper(trials - 1, trials, confidence) == pytest.approx(
        expected, rel=2e-11, abs=0,
    )


def test_large_sample_one_event_bound_against_decimal_closed_polynomial():
    # At n=10 million the pinned SciPy beta PPF differs by ~1.1e-10 relative.
    # The independent closed-form CDF verifies which root is accurate without
    # loosening a tolerance merely to make two implementations agree.
    trials = 10_000_000
    confidence = .95
    with localcontext() as context:
        context.prec = 90
        alpha = 1 - Decimal.from_float(confidence)
        lower, upper = Decimal(0), Decimal(1)
        for _ in range(350):
            p = (lower + upper) / 2
            q = 1 - p
            cdf = q ** (trials - 1) * (q + trials * p)
            if cdf > alpha:
                lower = p
            else:
                upper = p
        expected = float(upper)
    assert clopper_pearson_upper(1, trials, confidence) == pytest.approx(
        expected, rel=2e-13, abs=0,
    )


@pytest.mark.parametrize("target,confidence", [(.99, math.ulp(0.0)), (math.ulp(0.0), .95)])
def test_zero_event_planning_count_does_not_underflow_or_overflow(target, confidence):
    from fractions import Fraction

    ratio = Fraction(-math.log1p(-confidence)) / Fraction(-math.log1p(-target))
    result = minimum_zero_event_sample(target, confidence)
    assert result >= 1
    assert result == math.ceil(ratio)
    assert result - 1 < ratio <= result
