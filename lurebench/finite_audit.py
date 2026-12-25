"""Exact, one-sided event-count bounds for a fixed, finite audit population.

Assume one fixed-size simple random sample without replacement. The event
status of each unit is fixed before sampling. Cleared units must really be
non-events; putting all unresolved sample units on the event side can only
increase the bound. No independence model on the population is required.
"""

from __future__ import annotations

from math import comb

MAX_POPULATION = 10_000
_SCALE = 10_000


def _integer(value: int, minimum: int, maximum: int, name: str) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer from {minimum} to {maximum}")


def _design(population: int, confidence_bps: int) -> None:
    _integer(population, 1, MAX_POPULATION, "population")
    _integer(confidence_bps, 1, _SCALE - 1, "confidence_bps")


def _retained(population: int, sample: int, possible: int, total: int, cutoff: int) -> bool:
    """Is the number of samples with <= possible events strictly above cutoff?"""
    other = population - total
    start = max(0, sample - other)
    if possible < start:
        return False
    if possible >= min(sample, total):
        return True
    ways = comb(total, start) * comb(other, sample - start)
    count = ways
    # Move through the feasible left tail via the ratio of adjacent
    # hypergeometric masses. Each division is exact, including at the tails.
    for found in range(start, possible):
        if count > cutoff:
            return True
        ways = (ways * (total - found) * (sample - found)
                // ((found + 1) * (other - sample + found + 1)))
        count += ways
    return count > cutoff


def upper_total(population: int, sample: int, possible: int, confidence_bps: int = 9500) -> int:
    """Largest K for which P_K(X <= possible) > alpha, including sampled units.

    At the true K, the probability of a lower-tail value <= alpha is at most
    alpha by discreteness. The tail decreases as K increases, so the retained
    totals end at this bound. Strict comparison rejects exact equality.
    """
    _design(population, confidence_bps)
    _integer(sample, 1, population, "sample")
    _integer(possible, 0, sample, "possible")
    # The tail numerator is integral. Floor only the comparison threshold,
    # never a probability or a returned population count.
    cutoff = comb(population, sample) * (_SCALE - confidence_bps) // _SCALE
    low, high = possible, population - sample + possible
    while low < high:
        mid = (low + high + 1) // 2
        if _retained(population, sample, possible, mid, cutoff):
            low = mid
        else:
            high = mid - 1
    return low


def minimum_clean_sample(population: int, max_total: int, confidence_bps: int = 9500) -> int:
    """Smallest positive fixed sample that could attain the target if all clear.

    Rejecting K = max_total + 1 suffices by monotonicity. The probability
    of zero events at that K decreases with sample size. This plans a single
    draw; do not sample until a desired answer appears.
    """
    _design(population, confidence_bps)
    _integer(max_total, 0, population, "max_total")
    if max_total == population:
        return 1
    other = population - max_total - 1
    low, high = 1, other + 1
    while low < high:
        mid = (low + high) // 2
        if comb(other, mid) * _SCALE <= comb(population, mid) * (_SCALE - confidence_bps):
            high = mid
        else:
            low = mid + 1
    return low


def audit_bound(population: int, sample: int, confirmed: int, unresolved: int,
                confidence_bps: int = 9500) -> dict:
    """Account for every selected unit, retaining uncertainty in the upper limit."""
    _design(population, confidence_bps)
    _integer(sample, 1, population, "sample")
    _integer(confirmed, 0, sample, "confirmed")
    _integer(unresolved, 0, sample - confirmed, "unresolved")
    possible = confirmed + unresolved
    upper = upper_total(population, sample, possible, confidence_bps)
    return {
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
    }


def clearance_margin(population: int, sample: int, confirmed: int, unresolved: int,
                     max_total: int, confidence_bps: int = 9500) -> dict:
    """How many additional mistaken clearances would put the upper limit over a cap?

    A sensitivity analysis, not an estimate of review accuracy. Count all
    uncertain and missing reviews as possible events *before* varying the
    number of mistakes among the remaining clearances.
    """
    bound = audit_bound(population, sample, confirmed, unresolved, confidence_bps)
    _integer(max_total, 0, population, "max_total")
    first = at_first = None
    last = bound["cleared"]
    if bound["upper_total"] > max_total:
        first, at_first, last = 0, bound["upper_total"], None
    elif max_total < population:
        # U(x+m) > cap exactly when the first over-cap total survives
        # the lower-tail test. Its CDF increases monotonically with m.
        cutoff = comb(population, sample) * (_SCALE - confidence_bps) // _SCALE
        low, high = 1, bound["cleared"]
        while low < high:
            mid = (low + high) // 2
            if _retained(population, sample, bound["possible"] + mid, max_total + 1, cutoff):
                high = mid
            else:
                low = mid + 1
        first, last = low, low - 1
        at_first = upper_total(population, sample, bound["possible"] + first, confidence_bps)
    return {
        "schema": "lurebench-clearance-margin-v1", "bound": bound,
        "margin": {
            "max_total": max_total, "last_within": last, "first_exceeding": first,
            "upper_at_first_exceeding": at_first,
        },
    }
