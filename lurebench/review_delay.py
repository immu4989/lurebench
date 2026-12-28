"""Sharp finite-cohort bounds on on-time closures from unlinked period totals."""

from collections import deque

_LIMIT = 1_000_000_000


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid review count or policy")
    return value


def _extreme(periods, within, maximize, opening_due, inherited):
    """Linear sweep over batches, not individual cases.

    A neutral case can never contribute to the remaining objective: its
    deadline has passed or lies beyond the study. The remaining active
    batches have increasing deadlines. See docs/REVIEW_DELAY.md for proof.
    """
    # Opening deadlines strictly precede the first possible new deadline.
    active = deque([t, n] for t, n in enumerate(opening_due[:len(periods)]) if n)
    neutral = inherited + sum(opening_due[len(periods):])
    timely = 0
    for time, period in enumerate(periods):
        deadline = time + within
        arrivals = period["arrived"]
        if deadline >= len(periods):
            neutral += arrivals
        elif arrivals:
            active.append([deadline, arrivals])
        while active and active[0][0] < time:
            neutral += active.popleft()[1]
        closing = period["closed"]
        if not maximize:
            used = min(neutral, closing)
            neutral -= used
            closing -= used
        # Maximize by taking the earliest deadline; minimize by leaving
        # earlier deadlines to expire and taking the latest one first.
        while active and closing:
            batch = active[0 if maximize else -1]
            used = min(batch[1], closing)
            batch[1] -= used
            closing -= used
            timely += used
            if not batch[1]:
                if maximize:
                    active.popleft()
                else:
                    active.pop()
        neutral -= closing  # remaining closures can only be neutral
    return timely


def _opening(data, within):
    if data["schema"] == "lure-review-counts-v1":
        return 0, []
    inherited = _integer(data["opening_overdue"], 0, _LIMIT)
    due = data["opening_due"]
    if type(due) is not list or len(due) != within:
        raise ValueError("expected opening counts by remaining deadline")
    for amount in due:
        _integer(amount, 0, _LIMIT)
    _integer(inherited + sum(due), 1, _LIMIT)
    return inherited, due


def _target(matured, target, low, high):
    if not matured:
        return None, "no_matured"
    required = (target * matured + 9999) // 10_000
    return required, "met" if low >= required else "missed" if high < required else "indeterminate"


def review_delay(data: dict) -> dict:
    """Bound cases due inside the window, separating inherited overdue work."""
    return _analyze(data, include_empty_opening=False)


def _analyze(data: dict, *, include_empty_opening: bool) -> dict:
    if type(data) is not dict or type(data.get("schema")) is not str:
        raise ValueError("expected a review counts document")
    fields = {"schema", "within", "target_bps", "periods"}
    if data["schema"] == "lure-review-window-counts-v1":
        fields.update(("opening_overdue", "opening_due"))
    elif data["schema"] != "lure-review-counts-v1":
        raise ValueError("expected a review counts document")
    if data.keys() != fields:
        raise ValueError("expected a review counts document")
    within = _integer(data["within"], 0, 3659)
    target = _integer(data["target_bps"], 1, 10000)
    periods = data["periods"]
    if type(periods) is not list or not 1 <= len(periods) <= 3660:
        raise ValueError("expected a bounded series of consecutive periods")
    inherited, opening_due = _opening(data, within)
    opening = inherited + sum(opening_due)
    matured = sum(opening_due[:len(periods)])
    future = opening - inherited - matured
    arrived = closed = forced_due_closures = 0
    remaining_inherited = inherited
    for time, period in enumerate(periods):
        if type(period) is not dict or period.keys() != {"arrived", "closed"}:
            raise ValueError("invalid period fields")
        count = _integer(period["arrived"], 0, _LIMIT)
        arrived += count
        closed += _integer(period["closed"], 0, _LIMIT)
        if opening + arrived > _LIMIT or closed > opening + arrived:
            raise ValueError("infeasible review history or case limit exceeded")
        if time + within < len(periods):
            matured += count
        else:
            future += count
        # Prefer closing cases outside a chosen group first. Every prefix
        # deficit forces closures from the group; only the largest matters.
        remaining_inherited = min(remaining_inherited, opening + arrived - closed)
        forced_due_closures = max(forced_due_closures, closed - future)
    if opening + arrived == 0:
        raise ValueError("at least one arrival is required")
    low = _extreme(periods, within, False, opening_due, inherited)
    high = _extreme(periods, within, True, opening_due, inherited)
    required, status = _target(matured, target, low, high)
    report = {
        "schema": "lure-review-delay-v1", "periods": len(periods), "within": within,
        "target_bps": target, "arrived": arrived, "closed": closed, "open": opening + arrived - closed,
        "matured": matured, "not_yet_due": future,
        "on_time": {"low": low, "high": high},
        "missed": {"low": matured - high, "high": matured - low},
        "required_on_time": required, "target_status": status,
    }
    if opening or include_empty_opening:
        due = inherited + matured
        report.update({
            "schema": "lure-review-window-delay-v1",
            "opening": opening, "opening_overdue": inherited,
            "opening_overdue_remaining": {
                "low": max(0, inherited - closed), "high": remaining_inherited,
            },
            "overdue_at_end": {
                "low": max(0, due - closed), "high": due - forced_due_closures,
            },
        })
    return report
