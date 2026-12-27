"""Minimum additional unit review slots for a fixed inclusive deadline.

Backward feasibility requirements plus forward work-conserving dispatch.
See docs/REVIEW_PLAN.md for the optimality proof and operating assumptions.
"""

from .review_delay import _integer

_MAX = 1_000_000_000


def _arrivals(data):
    if (type(data) is not dict or data.keys() != {"schema", "within", "periods"}
            or type(data["schema"]) is not str or data["schema"] != "lure-review-capacity-v1"):
        raise ValueError("expected a review capacity scenario")
    within = _integer(data["within"], 0, 3659)
    periods = data["periods"]
    if type(periods) is not list or not 1 <= len(periods) <= 3660:
        raise ValueError("invalid planning horizon")
    prefix = [0]
    for i, row in enumerate(periods):
        if type(row) is not dict or row.keys() != {"arrived", "base", "standby"}:
            raise ValueError("invalid capacity fields")
        for count in row.values():
            _integer(count, 0, _MAX)
        if row["arrived"] and i + within >= len(periods):
            raise ValueError("include all periods through the last deadline")
        prefix.append(prefix[-1] + row["arrived"])
    _integer(prefix[-1], 1, _MAX)
    return prefix


def plan_review(data: dict) -> dict:
    """Minimize total added slots, or return a provably overloaded interval."""
    prefix = _arrivals(data)
    periods, within = data["periods"], data["within"]
    result = {
        "schema": "lure-review-plan-v1", "periods": len(periods),
        "within": within, "arrived": prefix[-1],
    }
    # need[t] is the minimum cumulative closures through t, even if every
    # later base and standby slot can be used. Remember the binding deadline.
    need = [0] * len(periods)
    carry = end = 0
    for t in reversed(range(len(periods))):
        due = prefix[max(0, t + 1 - within)]
        if due >= carry:
            carry, end = due, t
        need[t] = carry
        carry -= periods[t]["base"] + periods[t]["standby"]
        if carry > prefix[t]:
            # Cases not yet released before t cannot use earlier slots.
            required = prefix[end + 1 - within] - prefix[t]
            shortfall = carry - prefix[t]
            return {
                **result, "feasible": False, "minimum_added": None, "schedule": None,
                "bottleneck": {"start": t, "end": end, "required": required,
                               "available": required - shortfall, "shortfall": shortfall},
            }

    schedule = []
    done = extra = 0
    for t, row in enumerate(periods):
        # Close oldest pending cases first. Never activate standby before
        # the latest period that preserves feasibility for every deadline.
        base = min(row["base"], prefix[t + 1] - done)
        added = max(0, need[t] - done - base)
        done += base + added
        extra += added
        schedule.append({"added": added, "closed": base + added, "open": prefix[t + 1] - done})
    return {
        **result, "feasible": True, "minimum_added": extra,
        "schedule": schedule, "bottleneck": None,
    }
