"""Joint count/value sensitivity when only the total face value of a cell is known."""

from collections import Counter

from .payment_exposure import _MAX_CENTS, _completions, _validate


def _steps(cells: list[dict]) -> tuple[int, int, Counter]:
    """Start at the smallest miss delta and price every possible +1 step.

    In a cell all payments have the same set of allowed miss deltas: a
    contiguous subset of {-1, 0, 1}. For fixed deltas the objective is
    linear in the amounts. Transfer cents to the highest-coefficient rows
    (lowest for minimization) until at most one amount is interior. Thus
    BOTH optima can use the same multiset of amounts, permuted as needed.
    Represent each cell with at most three runs, never synthetic IDs.
    """
    start_count = start_value = 0
    steps = Counter()
    for cell in cells:
        changes = [f * (b - c) for b, c, f in _completions(cell)]
        base = min(changes)
        width = max(changes) - base
        n, total = cell["payments"], cell["usd_cents"]
        start_count += base * n
        start_value += base * total
        full, residual = divmod(total - n, _MAX_CENTS - 1)
        steps[_MAX_CENTS] += width * full
        if residual:
            steps[1 + residual] += width
        steps[1] += width * (n - full - int(residual != 0))
    return start_count, start_value, steps


def payment_tradeoff(data: dict, missed_change: int) -> dict:
    """Sharp endpoints over completions AND all within-cell amount assignments."""
    if type(missed_change) is not int or not -10_000 <= missed_change <= 10_000:
        raise ValueError("invalid missed payment change")
    first, initial, steps = _steps(_validate(data))
    last = first + sum(steps.values())
    ordered = sorted(steps.items())

    def bound(count: int, *, upper: bool) -> int:
        remaining = count - first
        cents = initial
        for price, length in (reversed(ordered) if upper else ordered):
            take = min(remaining, length)
            cents += price * take
            remaining -= take
            if not remaining:
                break
        return cents

    # Both envelopes increase strictly with count: each step costs >= 1 cent.
    # Hence a sign reversal exists iff it is possible at the count nearest 0
    # on the requested side. These flags are not conditioned on missed_change.
    feasible = first <= missed_change <= last
    return {
        "schema": "lure-payment-tradeoff-v1",
        "basis": "cells",
        "missed_change": missed_change,
        "feasible": feasible,
        "usd_cents": {
            "low": bound(missed_change, upper=False),
            "high": bound(missed_change, upper=True),
        } if feasible else None,
        "fewer_misses_more_value_possible": first < 0 and bound(min(last, -1), upper=True) > 0,
        "more_misses_less_value_possible": last > 0 and bound(max(first, 1), upper=False) < 0,
        "same_misses_different_value_possible": first <= 0 <= last and (
            bound(0, upper=False) != 0 or bound(0, upper=True) != 0
        ),
    }
