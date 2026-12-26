"""Referral metrics for one frozen population with partial adjudication.

Uncertainty is shared: all reported ranges follow from the same one-sided
upper count in the unrouted queue and the unresolved referrals. They are
not independent confidence intervals or estimates of investigator outcomes.
"""

from __future__ import annotations

from fractions import Fraction

from .finite_audit import MAX_POPULATION, _integer, audit_bound


def _fraction(value):
    return {"numerator": value.numerator, "denominator": value.denominator}


def _rate(numerator, other):
    """Project a rectangle onto x/(x+y), excluding only the undefined origin."""
    # Increasing x and decreasing y never lowers the rate. On either axis
    # all defined points give the same value. Corners thus suffice even
    # when the origin is possible or is the only feasible point.
    rates = [
        Fraction(x, x + y) for x in numerator.values() for y in other.values() if x + y
    ]
    return {
        "low": _fraction(min(rates)) if rates else None,
        "high": _fraction(max(rates)) if rates else None,
        "undefined_possible": numerator["low"] == other["low"] == 0,
    }


def _interval(low, high):
    return {"low": low, "high": high}


def routing_bounds(population: int, sample: int, confirmed: int, unresolved: int, *,
                   routed_fraud: int, routed_benign: int, routed_unresolved: int,
                   confidence_bps: int = 9500) -> dict:
    """Bound referral recall, false-positive rate and precision, not prevention.

    The first four counts refer only to the unrouted audit. The three
    routed counts must partition *all* referrals, including missing reviews.
    The caller must establish that partition and the validity of both
    positive and negative final decisions.
    """
    routed = {"fraud": routed_fraud, "benign": routed_benign, "unresolved": routed_unresolved}
    for name, count in routed.items():
        _integer(count, 0, MAX_POPULATION, name)
    referrals = sum(routed.values())
    _integer(referrals, 0, MAX_POPULATION, "referrals")
    bound = audit_bound(population, sample, confirmed, unresolved, confidence_bps)

    tp = _interval(routed_fraud, referrals - routed_benign)
    fp = _interval(routed_benign, referrals - routed_fraud)
    fn = _interval(confirmed, bound["upper_total"])
    tn = _interval(population - fn["high"], population - fn["low"])
    # TP and FP are complements, not two freely varying counts.
    precision = {
        endpoint: _fraction(Fraction(value, referrals)) if referrals else None
        for endpoint, value in tp.items()
    }
    return {
        "schema": "lurebench-routing-bounds-v1", "bound": bound,
        "processed": population + referrals, "routed": routed,
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "rates": {
            "recall": _rate(tp, fn), "false_positive_rate": _rate(fp, tn),
            "precision": {**precision, "undefined_possible": not referrals},
        },
    }
