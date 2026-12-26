"""Pre-draw sample allocation for paired referral changes."""

from __future__ import annotations

from .finite_audit import _SCALE, _integer
from .shift_width import _worst


def _validate(group: dict, name: str) -> None:
    if type(group) is not dict or group.keys() != {"population", "capacity", "reserve"}:
        raise ValueError(f"{name} requires population, capacity and reserve")
    _integer(group["population"], 0, 1000, f"{name}.population")
    _integer(group["capacity"], 0, group["population"], f"{name}.capacity")
    _integer(group["reserve"], 0, group["population"], f"{name}.reserve")


def _frontier(group: dict, tail_bps: int) -> list[tuple[int, int]]:
    """Keep (sample, width) only if no smaller sample is at least as precise."""
    options = []
    for sample in range(group["capacity"] + 1):
        width = _worst(group["population"], sample, group["reserve"], tail_bps)
        if not options or width < options[-1][1]:
            options.append((sample, width))
    return options


def _choose(added: dict, removed: dict, max_width: int, tail_bps: int):
    if added["population"] + removed["population"] <= max_width:
        return (0, added["population"]), (0, removed["population"])

    left = _frontier(added, tail_bps)
    right = left if added == removed else _frontier(removed, tail_bps)
    # If infeasible, take each minimum width at its earliest sample.
    choice = left[-1], right[-1]
    best = None
    j = len(right) - 1
    for sample, width in left:
        # Only the cheapest feasible partner can win. As left widths drop,
        # its index can only decrease, even if the raw widths fluctuate.
        while j > 0 and width + right[j - 1][1] <= max_width:
            j -= 1
        other_sample, other_width = right[j]
        combined = width + other_width
        key = sample + other_sample, combined, sample
        if combined <= max_width and (best is None or key < best):
            best = key
            choice = (sample, width), right[j]
    return choice


def plan_shift(added: dict, removed: dict, *, max_width: int, confidence_bps: int = 9500) -> dict:
    """Minimize fixed reviews for a worst-case high-minus-low count width.

    The three uncertain changes have equal width; net volume is exact.
    The guarantee requires no more
    unresolved reviews than reserved in each direction. If the target is
    unattainable, return the cheapest plan attaining the smallest width.
    """
    _integer(max_width, 0, 2000, "max_width")
    _integer(confidence_bps, 1, _SCALE - 4, "confidence_bps")
    _validate(added, "added")
    _validate(removed, "removed")

    tail_bps = _SCALE - (_SCALE - confidence_bps) // 4
    (sa, wa), (sr, wr) = _choose(added, removed, max_width, tail_bps)
    return {
        "schema": "lurebench-referral-shift-plan-v1",
        "confidence_bps": confidence_bps,
        "tail_confidence_bps": tail_bps,
        "max_width": max_width,
        "feasible": wa + wr <= max_width,
        "total_sample": sa + sr,
        "worst_width": wa + wr,
        "added": {**added, "sample": sa, "worst_width": wa},
        "removed": {**removed, "sample": sr, "worst_width": wr},
    }
