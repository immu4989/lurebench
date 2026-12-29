"""Exact paired referral bounds from aggregate payment cells, not loss estimates."""

from itertools import product

_DECISIONS = {"referred": (1,), "not_referred": (0,), "unknown": (0, 1)}
_LABELS = {"fraud": (1,), "benign": (0,), "unresolved": (0, 1)}
_UNITS = ("payments", "usd_cents")
_METRICS = ("referred", "missed_fraud", "benign_referred")
_MAX_CENTS = 100_000_000_000


def _validate(data: dict) -> list[dict]:
    if (type(data) is not dict or data.keys() != {"schema", "cells"}
            or any(type(key) is not str for key in data)
            or type(data["schema"]) is not str or data["schema"] != "lure-payment-cells-v1"
            or type(data["cells"]) is not list or not 1 <= len(data["cells"]) <= 27):
        raise ValueError("expected a payment cell table")

    seen = set()
    total = 0
    for cell in data["cells"]:
        if (type(cell) is not dict or any(type(key) is not str for key in cell)
                or cell.keys() != {"baseline", "candidate", "label", "payments", "usd_cents"}):
            raise ValueError("invalid payment cell")
        key = cell["baseline"], cell["candidate"], cell["label"]
        if (any(type(item) is not str for item in key) or key[0] not in _DECISIONS
                or key[1] not in _DECISIONS or key[2] not in _LABELS or key in seen):
            raise ValueError("invalid or repeated payment category")
        seen.add(key)
        n, cents = cell["payments"], cell["usd_cents"]
        if (type(n) is not int or not 1 <= n <= 10_000 - total
                or type(cents) is not int or not n <= cents <= n * _MAX_CENTS):
            raise ValueError("inconsistent payment count or face value")
        total += n
    return data["cells"]


def _scores(referred: int, fraud: int) -> tuple[int, int, int]:
    return referred, fraud * (1 - referred), (1 - fraud) * referred


def _completions(cell: dict):
    return product(
        _DECISIONS[cell["baseline"]], _DECISIONS[cell["candidate"]], _LABELS[cell["label"]]
    )


def _miss_interval(cell: dict) -> tuple[int, int]:
    changes = [fraud * (before - after) for before, after, fraud in _completions(cell)]
    return min(changes), max(changes)


def _concentrated_amounts(n: int, total: int):
    """Yield (amount, multiplicity) at the most unequal permitted split."""
    full, residual = divmod(total - n, _MAX_CENTS - 1)
    if full:
        yield _MAX_CENTS, full
    if residual:
        yield 1 + residual, 1
    ones = n - full - bool(residual)
    if ones:
        yield 1, ones


def _outcomes(cell: dict):
    """At most eight completions per cell. Both policies see the SAME label."""
    for before, after, fraud in _completions(cell):
        baseline = _scores(before, fraud)
        candidate = _scores(after, fraud)
        delta = tuple(c - b for b, c in zip(baseline, candidate, strict=True))
        yield (*baseline, *candidate, *delta, max(delta[1], 0), max(-delta[1], 0))


def payment_exposure(data: dict) -> dict:
    """Bound each metric separately on a fixed cohort; no sampling or imputation.

    Every payment in one cell allows the same completions. For a particular
    metric, assigning the minimizing (or maximizing) completion to the entire
    cell attains its endpoint for both count and positive face value. Thus no
    individual amounts are needed. Different metrics may need different worlds.
    """
    cells = _validate(data)

    def amount(rows):
        return {unit: sum(row[unit] for row in rows) for unit in _UNITS}

    report = {
        "schema": "lure-payment-exposure-v1",
        "total": amount(cells),
        "incomplete": amount([
            c for c in cells if c["label"] == "unresolved"
            or "unknown" in (c["baseline"], c["candidate"])
        ]),
        "unresolved": amount([c for c in cells if c["label"] == "unresolved"]),
        "baseline_unknown": amount([c for c in cells if c["baseline"] == "unknown"]),
        "candidate_unknown": amount([c for c in cells if c["candidate"] == "unknown"]),
    }
    groups = ("baseline", "candidate", "change")
    for group in groups:
        report[group] = {name: {} for name in _METRICS}
    report["new_misses"] = {}
    report["removed_misses"] = {}
    metrics = [report[g][name] for g in groups for name in _METRICS]
    metrics.extend([report["new_misses"], report["removed_misses"]])
    for metric in metrics:
        metric.update({unit: {"low": 0, "high": 0} for unit in _UNITS})
    for cell in cells:
        columns = zip(*_outcomes(cell), strict=True)
        for metric, values in zip(metrics, columns, strict=True):
            low, high = min(values), max(values)
            for unit in _UNITS:
                metric[unit]["low"] += low * cell[unit]
                metric[unit]["high"] += high * cell[unit]
    return report
