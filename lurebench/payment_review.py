"""Bound how much paired missed-fraud uncertainty K complete reviews can remove."""

from collections import Counter

from .payment_exposure import _concentrated_amounts, _miss_interval, _validate


def _largest(scores: Counter, budget: int) -> int:
    """Sum the largest K whole-row gains from at most three runs per cell."""
    result = 0
    for score in sorted(scores, reverse=True):
        take = min(budget, scores[score])
        result += score * take
        budget -= take
        if not budget:
            break
    return result


def payment_review(data: dict, budget: int) -> dict:
    """Sharp bounds on the two separate optima, not a joint allocation.

    Each complete review fixes a single payment's contribution to the
    change in misses. The width it removes is independent of what we learn.
    For any number taken from a cell the sum of its largest amounts is
    minimized by balancing and maximized by concentration. These splits
    therefore also attain the extrema after optimizing across cells.
    """
    if type(budget) is not int or not 0 <= budget <= 10_000:
        raise ValueError("invalid payment review budget")
    counts, balanced, concentrated = Counter(), Counter(), Counter()
    payments = cents = 0
    for cell in _validate(data):
        low, high = _miss_interval(cell)
        width = high - low
        if not width:
            continue
        n, total = cell["payments"], cell["usd_cents"]
        payments += width * n
        cents += width * total
        counts[width] += n
        # A width-two payment is one indivisible review, not two steps.
        average, remainder = divmod(total, n)
        balanced[width * average] += n - remainder
        if remainder:
            balanced[width * (average + 1)] += remainder
        for amount, length in _concentrated_amounts(n, total):
            concentrated[width * amount] += length

    informative = sum(counts.values())
    count_gain = _largest(counts, budget)
    least, most = _largest(balanced, budget), _largest(concentrated, budget)
    return {
        "schema": "lure-payment-review-v1",
        "basis": "cells",
        "budget": budget,
        "informative": informative,
        "selected": min(budget, informative),
        "initial_width": {"payments": payments, "usd_cents": cents},
        "best_reduction": {
            "payments": {"low": count_gain, "high": count_gain},
            "usd_cents": {"low": least, "high": most},
        },
        "remaining_width": {
            "payments": {"low": payments - count_gain, "high": payments - count_gain},
            "usd_cents": {"low": cents - most, "high": cents - least},
        },
    }
