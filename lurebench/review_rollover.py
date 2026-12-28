"""Sharp two-window review-delay bounds conditional on the opening inventory."""

from .review_delay import _LIMIT, _analyze, _extreme, _target


def _before_boundary(left, right, first, second):
    """Pin how many future-deadline cases had to close in the first window."""
    periods, delay = left["periods"], left["within"]
    n = len(periods)
    opening_due = left.get("opening_due", [0] * delay)
    survivors = right.get("opening_due", [0] * delay)
    # For a deadline n+j, the original release was n+j-delay. Each such
    # batch is known exactly, including the ones released before period 0.
    released = [0] * n
    ahead = 0
    for j, remaining in enumerate(survivors):
        start = n + j - delay
        size = opening_due[n + j] if start < 0 else periods[start]["arrived"]
        if remaining > size:
            raise ValueError("impossible opening deadline count")
        released[max(0, start)] += size - remaining
        if j < second["periods"]:
            ahead += size - remaining

    # Older cases comprise inherited overdue work and all cases due in
    # the first window. Exactly this many must close before the boundary.
    inherited = first["opening_overdue"]
    older = inherited + first["matured"] - second["opening_overdue"]
    if older < 0 or older + sum(released) != first["closed"]:
        raise ValueError("inconsistent carryover")
    early, late = [], []
    future = closed = earliest = latest = 0
    for i, row in enumerate(periods):
        future += released[i]
        closed += row["closed"]
        # All older releases precede (or coincide with) any future ones.
        # Give them the earliest slots to maximize timeliness, or prefer
        # available future closures to push the older slots as late as possible.
        most = min(older, closed)
        least = max(latest, closed - future)
        if least > most:
            raise ValueError("boundary requires a closure before release")
        arrived = row["arrived"] if i + delay < n else 0
        early.append({"arrived": arrived, "closed": most - earliest})
        late.append({"arrived": arrived, "closed": least - latest})
        earliest, latest = most, least
    due = opening_due[:n]
    return (ahead, _extreme(late, delay, False, due, inherited),
            _extreme(early, delay, True, due, inherited))


def review_rollover(data: dict) -> dict:
    """Reconcile two consecutive windows; no case identity or FIFO assumption."""
    if (type(data) is not dict or data.keys() != {"schema", "left", "right"}
            or type(data["schema"]) is not str or data["schema"] != "lure-review-rollover-counts-v1"):
        raise ValueError("expected adjacent review counts")
    left, right = data["left"], data["right"]
    first = _analyze(left, include_empty_opening=True)
    second = _analyze(right, include_empty_opening=True)
    arrived = first["arrived"] + second["arrived"]
    target = first["target_bps"]
    if (first["within"] != second["within"] or target != second["target_bps"]
            or first["periods"] + second["periods"] > 3660
            or first["opening"] + arrived > _LIMIT or first["open"] != second["opening"]):
        raise ValueError("incompatible review windows")

    ahead, low, high = _before_boundary(left, right, first, second)
    matured = first["matured"] + second["matured"] + ahead
    low += ahead + second["on_time"]["low"]
    high += ahead + second["on_time"]["high"]
    required, status = _target(matured, target, low, high)
    return {
        "schema": "lure-review-rollover-v1",
        "left_periods": first["periods"], "right_periods": second["periods"],
        "within": first["within"], "target_bps": target, "opening": first["opening"],
        "arrived": arrived, "closed": first["closed"] + second["closed"], "open": second["open"],
        "carried": first["open"], "carried_overdue": second["opening_overdue"],
        "closed_ahead": ahead, "matured": matured,
        "on_time": {"low": low, "high": high},
        "missed": {"low": matured - high, "high": matured - low},
        "required_on_time": required, "target_status": status,
        "overdue_at_end": second["overdue_at_end"],
    }
