"""Sharp conditional benign referral changes over grouped payment evidence."""

from collections import Counter, defaultdict

from .payment_exposure import _completions, _concentrated_amounts, _validate


def _frontier(cell: dict) -> dict[int, set[int]]:
    """Map each possible change in misses to its allowed benign changes."""
    allowed = defaultdict(set)
    for before, after, fraud in _completions(cell):
        missed = fraud * (before - after)
        allowed[missed].add((1 - fraud) * (after - before))
    return dict(allowed)


def _optimum(groups: list[tuple[dict, dict]], steps: int, *, upper: bool) -> tuple[int, int]:
    # For fixed completions the objective is linear in each amount. To
    # maximize, move cents to the highest benign coefficients; reverse for
    # minimum. Within a cell completions are interchangeable, so the same
    # concentrated multiset suffices for both ends, even with K fixed.
    prices = Counter()
    count = cents = 0
    extreme = max if upper else min
    for cell, allowed in groups:
        values = [extreme(allowed[x]) for x in sorted(allowed)]
        n, total = cell["payments"], cell["usd_cents"]
        count += values[0] * n
        cents += values[0] * total
        for left, right in zip(values, values[1:], strict=False):
            for amount, size in _concentrated_amounts(n, total):
                prices[(right - left) * amount] += size

    # The only two-step frontiers are flat or 0, +/-1, 0. Thus ordering
    # the increments by price respects per-payment precedence. A step's
    # sign recovers its count effect, so the same order optimizes counts.
    for price in sorted(prices, reverse=upper):
        taken = min(steps, prices[price])
        count += ((price > 0) - (price < 0)) * taken
        cents += price * taken
        steps -= taken
        if not steps:
            break
    return count, cents


def payment_burden(data: dict, missed_change: int) -> dict:
    """Bound change in legitimate referrals for one feasible net miss count."""
    if type(missed_change) is not int or not -10_000 <= missed_change <= 10_000:
        raise ValueError("invalid missed payment change")
    groups = [(c, _frontier(c)) for c in _validate(data)]
    first = sum(min(choices) * c["payments"] for c, choices in groups)
    last = sum(max(choices) * c["payments"] for c, choices in groups)
    feasible = first <= missed_change <= last
    bounds = None
    if feasible:
        low = _optimum(groups, missed_change - first, upper=False)
        high = _optimum(groups, missed_change - first, upper=True)
        bounds = {
            "payments": {"low": low[0], "high": high[0]},
            "usd_cents": {"low": low[1], "high": high[1]},
        }
    return {
        "schema": "lure-payment-burden-v1",
        "basis": "cells",
        "missed_change": missed_change,
        "feasible": feasible,
        "benign_referred": bounds,
    }
