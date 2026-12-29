"""Replay grouped payment reviews without individual amounts or payment IDs."""

import json
from hashlib import sha256

from .payment_exposure import _miss_interval, _validate, payment_exposure

_FIELDS = ("baseline", "candidate", "label")
_GAPS = ("unknown", "unknown", "unresolved")
_UNITS = ("payments", "usd_cents")


def _fields(obj, fields) -> None:
    if (type(obj) is not dict or any(type(k) is not str for k in obj)
            or obj.keys() != set(fields)):
        raise ValueError("invalid payment change fields")


def _triple(row: dict, side: str) -> tuple:
    state = row[side]
    _fields(state, _FIELDS)
    cell = {**state, "payments": row["payments"], "usd_cents": row["usd_cents"]}
    _validate({"schema": "lure-payment-cells-v1", "cells": [cell]})
    return tuple(state[k] for k in _FIELDS)


def _validated(data: dict) -> list[dict]:
    _fields(data, ("schema", "budget", "changes"))
    rows, budget = data["changes"], data["budget"]
    # Each decision or label admits five ordered transitions: two fixed
    # values and three outcomes from a gap. Unselected rows cannot change.
    if (type(data["schema"]) is not str or data["schema"] != "lure-payment-changes-v1"
            or type(budget) is not int or not 0 <= budget <= 10_000
            or type(rows) is not list or not 1 <= len(rows) <= 5**3 + 3**3):
        raise ValueError("invalid payment changes")
    keys = set()
    total = 0
    for row in rows:
        _fields(row, ("before", "after", "selected", "payments", "usd_cents"))
        old, new = _triple(row, "before"), _triple(row, "after")
        selected = row["selected"]
        total += row["payments"]
        if (type(selected) is not bool or total > 10_000 or (old, new, selected) in keys
                or (not selected and old != new)
                or any(x != y and x != gap for x, y, gap in zip(old, new, _GAPS, strict=True))):
            raise ValueError("inconsistent payment changes")
        keys.add((old, new, selected))
    return rows


def _check_ranking(rows: list[dict], budget: int) -> tuple[int, dict]:
    """Test existence of a cents-first selection, not the actual private order.

    The smallest amount in a selected group cannot exceed floor(mean);
    the largest in an unselected group cannot be below ceil(mean). Splitting
    each group's cents as evenly as possible attains both limits at once.
    Compare the width tiebreak as well. Within exact ties an assignment of
    unseen IDs can always place the selected payments first.
    """
    informative = selected = gain = cents = 0
    worst_selected = None
    best_remaining = (0, 0)
    for row in rows:
        low, high = _miss_interval(row["before"])
        width = high - low
        n, amount = row["payments"], row["usd_cents"]
        if width:
            informative += n
        if row["selected"]:
            if not width:
                raise ValueError("uninformative selection")
            selected += n
            gain += width * n
            cents += width * amount
            score = (width * (amount // n), width)
            if worst_selected is None or score < worst_selected:
                worst_selected = score
        else:
            score = (width * ((amount + n - 1) // n), width)
            best_remaining = max(best_remaining, score)
    if (selected != min(budget, informative)
            or (worst_selected is not None and worst_selected < best_remaining)):
        raise ValueError("impossible selection for this review budget")
    return selected, {"payments": gain, "usd_cents": cents}


def _reconstruct(rows: list[dict], side: str) -> tuple[str, dict]:
    grouped = {}
    for row in rows:
        key = tuple(row[side][k] for k in _FIELDS)
        cell = grouped.setdefault(key, {**row[side], "payments": 0, "usd_cents": 0})
        for unit in _UNITS:
            cell[unit] += row[unit]
    table = {"schema": "lure-payment-cells-v1", "cells": [grouped[k] for k in sorted(grouped)]}
    encoded = json.dumps(table, sort_keys=True, separators=(",", ":")) + "\n"
    return sha256(encoded.encode()).hexdigest(), payment_exposure(table)["change"]["missed_fraud"]


def payment_followup(changes: dict) -> dict:
    """Check one ID-free table and reconstruct both canonical cell digests."""
    rows = _validated(changes)
    selected, planned = _check_ranking(rows, changes["budget"])
    before_pin, before = _reconstruct(rows, "before")
    after_pin, after = _reconstruct(rows, "after")
    unchanged = completed = 0
    for row in rows:
        if row["selected"]:
            if row["before"] == row["after"]:
                unchanged += row["payments"]
            elif not any(row["after"][k] == gap for k, gap in zip(_FIELDS, _GAPS, strict=True)):
                completed += row["payments"]
    return {
        "schema": "lure-payment-followup-v1",
        "budget": changes["budget"],
        "total": sum(r["payments"] for r in rows),
        "selected": selected,
        "completed": completed,
        "partial": selected - unchanged - completed,
        "unchanged": unchanged,
        "before_cells_sha256": before_pin,
        "after_cells_sha256": after_pin,
        "before": before,
        "after": after,
        "planned_reduction": planned,
        "observed_reduction": {
            unit: (before[unit]["high"] - before[unit]["low"])
            - (after[unit]["high"] - after[unit]["low"])
            for unit in _UNITS
        },
    }
