"""Sharp extra-arrival limits for a fixed review plan. See docs/REVIEW_HEADROOM.md."""

from itertools import accumulate

from .review_plan import plan_review


def _limits(periods, within, schedule, *, surge):
    # Before a surprise increase, actual closures (not slots) count. From the
    # arrival period onward every slot in the selected mode is available.
    capacity = list(accumulate((
        row["base"] + (row["standby"] if surge else slot["added"])
        for row, slot in zip(periods, schedule, strict=True)
    ), initial=0))
    eligible = len(periods) - within
    due = 0
    done = 0
    margin = []
    expired = []
    for i in range(eligible):
        due += periods[i]["arrived"]
        margin.append(capacity[i + within + 1] - due)
        expired.append(capacity[i] - done)
        done += schedule[i]["closed"]

    # At every deadline t >= i + within, the burst must fit alongside
    # baseline work due by t. Take suffix minima, breaking ties to the left.
    headroom = [0] * eligible
    deadlines = [0] * eligible
    binding = eligible - 1
    for i in reversed(range(eligible)):
        if margin[i] <= margin[binding]:
            binding = i
        headroom[i] = margin[binding] - expired[i]
        deadlines[i] = binding + within
    guaranteed = min(headroom)
    return {
        "extra_by_period": headroom,
        "binding_deadline": deadlines,
        "guaranteed_extra": guaranteed,
        "weakest_periods": [i for i, count in enumerate(headroom) if count == guaranteed],
    }


def review_headroom(data: dict) -> dict:
    """Find each period's safe burst and the total safe under any distribution."""
    plan = plan_review(data)
    schedule = plan.pop("schedule")
    result = {**plan, "schema": "lure-review-headroom-v1", "committed": None, "surge": None}
    if plan["feasible"]:
        for mode in ("committed", "surge"):
            result[mode] = _limits(data["periods"], plan["within"], schedule, surge=mode == "surge")
    return result
