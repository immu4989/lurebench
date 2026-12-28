"""Minimum advance reservations against unknown extra arrivals; see docs/REVIEW_RESERVE.md."""

from collections import deque
from itertools import accumulate

from .review_delay import _integer
from .review_plan import _arrivals


def _certificate(parents):
    """Follow the tight prefix bounds backwards, skipping flat steps."""
    proof = []
    t = len(parents) - 1
    while t >= 0:
        if parents[t] is None:
            t -= 1
        else:
            start, end = parents[t]
            proof.append([start, t, end])
            t = start - 1
    return proof[::-1]


def reserve_review(data: dict, extra: int) -> dict:
    """Reserve a fixed minimum number of slots for every placement of up to extra cases."""
    _integer(extra, 0, 10_000_000_000_000)
    arrivals = _arrivals(data)
    rows, delay = data["periods"], data["within"]
    n = len(rows)
    result = {
        "schema": "lure-review-reserve-v1", "periods": n, "within": delay,
        "arrived": arrivals[-1], "extra": extra,
    }
    base = list(accumulate((row["base"] for row in rows), initial=0))
    standby = list(accumulate((row["standby"] for row in rows), initial=0))
    # margin[e] uses the full available capacity through e. The minimum
    # margin in a suffix is its tightest deadline for any fixed start.
    margin = [base[e + 1] + standby[e + 1] - arrivals[max(0, e + 1 - delay)]
              for e in range(n)]
    tight = list(range(n))
    for e in range(n - 2, -1, -1):
        if margin[e] > margin[tight[e + 1]]:
            tight[e] = tight[e + 1]

    # X[t] counts reservations strictly before t. Every start i <= t
    # imposes a floor on X[t+1], even if all later standby is available.
    # Split at i = t - delay: older starts share a suffix, recent starts
    # retain their own. A decreasing deque tracks the latter's maximum.
    x = [0]
    parents = []
    recent = deque()
    oldest = None
    for t in range(n):
        if t + delay < n:
            e = tight[t + delay]
            required = arrivals[e + 1 - delay] - arrivals[t] + extra
            available = base[e + 1] - base[t] + standby[e + 1] - standby[t]
            if required > available:
                return {
                    **result, "feasible": False, "minimum_reserved": None,
                    "reserved": None, "lower_bound": None,
                    "bottleneck": {"start": t, "end": e, "required": required,
                                   "available": available, "shortfall": required - available},
                }
            score = x[t] + base[t] - arrivals[t] - margin[e]
            while recent and recent[-1][0] <= score:
                recent.pop()
            recent.append((score, t, e))

        i = t - delay
        if i >= 0:
            if recent and recent[0][1] == i:
                recent.popleft()
            candidate = (x[i] + base[i] - arrivals[i], i)
            if oldest is None or candidate > oldest:
                oldest = candidate
            e = tight[t]
            best = (oldest[0] - margin[e], oldest[1], e)
            if recent:
                best = max(best, recent[0])
        else:
            best = recent[0]

        score, start, end = best
        floor = extra + standby[t + 1] + score
        parents.append((start, end) if floor > x[t] else None)
        x.append(max(floor, x[t]))

    return {
        **result, "feasible": True, "minimum_reserved": x[-1],
        "reserved": [x[t + 1] - x[t] for t in range(n)],
        "lower_bound": _certificate(parents), "bottleneck": None,
    }
