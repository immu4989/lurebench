"""Reconstruct tiny payment lists to check whether a claimed top K can exist."""

from itertools import combinations_with_replacement, product

import pytest

from lurebench.payment_followup import payment_followup

MAX_CENTS = 100_000_000_000
DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
NARROW = ("referred", "unknown", "fraud")
WIDE = ("unknown", "unknown", "unresolved")
COMPLETE = ("referred", "not_referred", "fraud")


def _row(before, selected, payments, cents, after=None):
    keys = ("baseline", "candidate", "label")
    return {
        "before": dict(zip(keys, before, strict=True)),
        "after": dict(zip(keys, after or before, strict=True)),
        "selected": selected,
        "payments": payments,
        "usd_cents": cents,
    }


def _width(state):
    # A completion shares one fraud label between the two decisions.
    changes = []
    for baseline, candidate, label in product(DECISIONS[:2], DECISIONS[:2], LABELS[:2]):
        if (state["baseline"] in ("unknown", baseline)
                and state["candidate"] in ("unknown", candidate)
                and state["label"] in ("unresolved", label)):
            old = baseline == "not_referred" and label == "fraud"
            new = candidate == "not_referred" and label == "fraud"
            changes.append(new - old)
    return max(changes) - min(changes)


def _splits(row):
    """Permuting amounts within a single movement cannot affect the ranking."""
    n, total = row["payments"], row["usd_cents"]
    low = max(1, total - (n - 1) * MAX_CENTS)
    high = min(MAX_CENTS, total - (n - 1))
    for amounts in combinations_with_replacement(range(low, high + 1), n):
        if sum(amounts) == total:
            yield amounts


def _feasible(budget, rows):
    widths = [_width(row["before"]) for row in rows]
    for splits in product(*map(_splits, rows)):
        # IDs are free: assign selected payments earlier IDs on exact score/width ties.
        ranking = [
            (width * cents, width, row["selected"])
            for row, width, amounts in zip(rows, widths, splits, strict=True)
            for cents in amounts
        ]
        ranking.sort(reverse=True)
        if all(selected == (i < budget and width > 0)
               for i, (_, width, selected) in enumerate(ranking)):
            return True
    return False


def _check(budget, *rows):
    data = {"schema": "lure-payment-changes-v1", "budget": budget, "changes": list(rows)}
    expected = _feasible(budget, rows)
    try:
        report = payment_followup(data)
    except ValueError:
        assert not expected, data
    else:
        assert expected, data
        assert report["selected"] == sum(r["payments"] for r in rows if r["selected"])


@pytest.mark.parametrize("chosen,other", tuple(product((NARROW, WIDE), repeat=2)))
def test_every_small_pair_of_selected_and_unselected_splits(chosen, other):
    groups = [(n, n + extra) for n in range(1, 4) for extra in range(5)]
    for (n, total), (m, rest) in product(groups, repeat=2):
        _check(n, _row(other, False, m, rest), _row(chosen, True, n, total, COMPLETE))


def test_same_width_and_doubled_half_price_ties_near_the_cap():
    for deficit, offset in product(range(5), range(-2, 3)):
        # A singleton can straddle half the cap without a huge split search.
        for state, n, total in (
            (NARROW, 2, 2 * MAX_CENTS - (offset + 2)),
            (WIDE, 1, MAX_CENTS // 2 + offset),
        ):
            near_cap = 3 * MAX_CENTS - deficit
            _check(3, _row(NARROW, True, 3, near_cap), _row(state, False, n, total))
            _check(n, _row(NARROW, False, 3, near_cap), _row(state, True, n, total))


def test_different_movements_from_one_before_state_cannot_pool_their_cents():
    for completed, partial, skipped in product(range(2, 7), repeat=3):
        _check(
            4,
            _row(WIDE, True, 2, completed, COMPLETE),
            _row(WIDE, False, 2, skipped),
            _row(WIDE, True, 2, partial, NARROW),
            _row(NARROW, False, 1, 4),
        )


def test_all_before_states_and_selection_masks_across_budgets():
    for state in product(DECISIONS, DECISIONS, LABELS):
        peer = NARROW if state != NARROW else ("unknown", "referred", "fraud")
        for first, second, budget in product((False, True), (False, True), range(4)):
            _check(budget, _row(state, first, 1, 1), _row(peer, second, 1, 2))
