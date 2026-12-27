"""Sharp finite-cohort bounds on on-time closures from unlinked period totals."""

from collections import deque

_LIMIT = 1_000_000_000


def _integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid review count or policy")
    return value


def _extreme(periods, within, maximize):
    """Linear sweep over batches, not individual cases.

    A neutral case can never contribute to the remaining objective: its
    deadline has passed or lies beyond the study. The remaining active
    batches have increasing deadlines. See docs/REVIEW_DELAY.md for proof.
    """
    active = deque()
    neutral = timely = 0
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


def review_delay(data: dict) -> dict:
    """Bound mature-cohort timeliness. No FIFO, independence or rate assumptions."""
    if (type(data) is not dict
            or data.keys() != {"schema", "within", "target_bps", "periods"}
            or type(data["schema"]) is not str
            or data["schema"] != "lure-review-counts-v1"):
        raise ValueError("expected a review counts document")
    within = _integer(data["within"], 0, 3659)
    target = _integer(data["target_bps"], 1, 10000)
    periods = data["periods"]
    if type(periods) is not list or not 1 <= len(periods) <= 3660:
        raise ValueError("expected a bounded series of consecutive periods")
    arrived = closed = matured = 0
    for time, period in enumerate(periods):
        if type(period) is not dict or period.keys() != {"arrived", "closed"}:
            raise ValueError("invalid period fields")
        count = _integer(period["arrived"], 0, _LIMIT)
        arrived += count
        closed += _integer(period["closed"], 0, _LIMIT)
        if arrived > _LIMIT or closed > arrived:
            raise ValueError("infeasible review history or case limit exceeded")
        if time + within < len(periods):
            matured += count
    if not arrived:
        raise ValueError("at least one arrival is required")
    low = _extreme(periods, within, False)
    high = _extreme(periods, within, True)
    required = (target * matured + 9999) // 10000 if matured else None
    status = ("no_matured" if required is None else "met" if low >= required
              else "missed" if high < required else "indeterminate")
    return {
        "schema": "lure-review-delay-v1", "periods": len(periods), "within": within,
        "target_bps": target, "arrived": arrived, "closed": closed, "open": arrived - closed,
        "matured": matured, "not_yet_due": arrived - matured,
        "on_time": {"low": low, "high": high},
        "missed": {"low": matured - high, "high": matured - low},
        "required_on_time": required, "target_status": status,
    }
