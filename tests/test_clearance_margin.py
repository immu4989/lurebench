"""Exact sensitivity to hypothetical mistakes among cleared sample units."""

from fractions import Fraction
from itertools import combinations

import pytest

from lurebench import finite_audit


@pytest.mark.parametrize("args,last,first,upper", [
    # With three events, 1/20 triples are clean and 10/20 have at most one
    # event. Equality excludes that total; one more basis point retains it.
    ((6, 3, 0, 0, 2), 0, 1, 4),
    ((6, 3, 0, 0, 2, 9501), None, 0, 3),
    ((6, 3, 0, 0, 2, 5000), 1, 2, 4),
    ((6, 3, 0, 0, 2, 5001), 0, 1, 3),
    # For two through five possible events the 90% bounds are 6, 8, 9, 10.
    ((10, 5, 1, 1, 8, 9000), 1, 2, 9),
    ((10, 5, 1, 1, 10, 9000), 3, None, None),
    ((10_000, 10_000, 9999, 1, 9999), None, 0, 10_000),
])
def test_clearance_boundaries(args, last, first, upper):
    report = finite_audit.clearance_margin(*args)
    assert report["bound"]["confidence_bps"] == (args[5] if len(args) == 6 else 9500)
    assert report["margin"] == {
        "max_total": args[4],
        "last_within": last,
        "first_exceeding": first,
        "upper_at_first_exceeding": upper,
    }
    assert all(v is None or type(v) is int for v in report["margin"].values())


def _enumerated_bounds(population, sample, confidence_bps):
    """Label the first K units as events and count every equally likely draw."""
    draws = list(combinations(range(population), sample))
    alpha = Fraction(10_000 - confidence_bps, 10_000)
    bounds = [0] * (sample + 1)
    for total in range(population + 1):
        counts = [sum(unit < total for unit in draw) for draw in draws]
        for possible in range(sample + 1):
            if Fraction(sum(x <= possible for x in counts), len(draws)) > alpha:
                bounds[possible] = total
    return bounds


@pytest.mark.parametrize("population", range(1, 8))
@pytest.mark.parametrize("confidence_bps", [1, 5000, 9000, 9500, 9999])
def test_every_small_sample_split_and_cap(population, confidence_bps):
    for sample in range(1, population + 1):
        bounds = _enumerated_bounds(population, sample, confidence_bps)
        for possible, upper in enumerate(bounds):
            scenarios = bounds[possible:]
            for cap in range(population + 1):
                within = [m for m, u in enumerate(scenarios) if u <= cap]
                exceeding = [m for m, u in enumerate(scenarios) if u > cap]
                first = min(exceeding, default=None)
                for confirmed in range(possible + 1):
                    unresolved = possible - confirmed
                    args = population, sample, confirmed, unresolved, cap, confidence_bps
                    assert finite_audit.clearance_margin(*args) == {
                        "schema": "lurebench-clearance-margin-v1",
                        "bound": {
                            "schema": "lurebench-finite-audit-v1",
                            "population": population,
                            "sample": sample,
                            "confirmed": confirmed,
                            "unresolved": unresolved,
                            "cleared": sample - possible,
                            "possible": possible,
                            "confidence_bps": confidence_bps,
                            "upper_total": upper,
                            "upper_fraction": {"numerator": upper, "denominator": population},
                        },
                        "margin": {
                            "max_total": cap,
                            "last_within": max(within, default=None),
                            "first_exceeding": first,
                            "upper_at_first_exceeding": scenarios[first] if exceeding else None,
                        },
                    }, args


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _IntSubclass(1), 1.0, "1", None])
def test_every_argument_requires_a_plain_int(bad):
    args = (5, 1, 0, 0, 1, 9500)  # Replacing any one argument with 1 is valid.
    for index in range(len(args)):
        with pytest.raises(ValueError):
            finite_audit.clearance_margin(*args[:index], bad, *args[index + 1:])


@pytest.mark.parametrize("args", [
    (0, 1, 0, 0, 0), (10_001, 1, 0, 0, 0),
    (5, 0, 0, 0, 5), (5, 6, 0, 0, 5),
    (5, 3, -1, 1, 5), (5, 3, 1, -1, 5), (5, 3, 2, 2, 5),
    (5, 3, 0, 0, -1), (5, 3, 0, 0, 6),
    (5, 3, 0, 0, 5, 0), (5, 3, 0, 0, 5, 10_000),
])
def test_invalid_domains(args):
    with pytest.raises(ValueError):
        finite_audit.clearance_margin(*args)
