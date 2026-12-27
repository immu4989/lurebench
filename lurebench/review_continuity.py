"""Exact single-outage limits for a fixed, unannounced review interruption."""

from itertools import accumulate

from .review_plan import plan_review


def _limits(data, schedule, *, surge):
    periods, within = data["periods"], data["within"]
    prefix = list(accumulate((row["arrived"] for row in periods), initial=0))
    # Minimum closures needed through t if service resumes at t + 1.
    need = [0] * len(periods)
    carry = 0
    for t in reversed(range(len(periods))):
        need[t] = max(prefix[max(0, t + 1 - within)], carry)
        extra = periods[t]["standby"] if surge else schedule[t]["added"]
        carry = need[t] - periods[t]["base"] - extra

    # Both the required and completed prefixes are nondecreasing. The
    # first unsafe period can only move forward as the outage starts later.
    done = stop = 0
    durations = []
    for start, row in enumerate(schedule):
        stop = max(stop, start)
        while stop < len(need) and need[stop] <= done:
            stop += 1
        durations.append(stop - start)
        done += row["closed"]  # No surge before an unexpected interruption.
    return {
        "max_outage": durations,
        "critical_starts": [i for i, duration in enumerate(durations) if not duration],
    }


def review_continuity(data: dict) -> dict:
    """Compute every start's maximum tolerable duration in linear time and space."""
    plan = plan_review(data)
    schedule = plan.pop("schedule")
    return {
        **plan,
        "schema": "lure-review-continuity-v1",
        "committed": _limits(data, schedule, surge=False) if plan["feasible"] else None,
        "surge": _limits(data, schedule, surge=True) if plan["feasible"] else None,
    }
