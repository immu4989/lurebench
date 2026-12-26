"""Exact pre-draw workload allocation under fixed simultaneous audit rules."""

from __future__ import annotations

from math import comb

from .audit_family import family_budget
from .finite_audit import _SCALE, _integer, _retained, upper_total


def _validate(site):
    if type(site) is not dict or site.keys() != {"population", "capacity", "reserve"}:
        raise ValueError("expected population, capacity and reserve per site")
    _integer(site["population"], 1, 1000, "population")
    _integer(site["capacity"], 1, site["population"], "capacity")
    _integer(site["reserve"], 0, min(10, site["capacity"]), "reserve")


def _choices(site, level, floor, slack):
    """Yield (excess above capacity limit, minimum reviews) at each step.

    Coupling two fixed samples as prefixes of a uniform permutation shows
    that P(X <= r) cannot increase as the sample grows. For each allowed K,
    reduce the sample until one fewer review would retain K+1. As K grows
    we need only move down, at most N steps over the entire frontier.
    """
    n, sample, reserve = site["population"], site["capacity"], site["reserve"]
    minimum = max(1, reserve)
    previous = None
    for k in range(floor, min(n, floor + slack) + 1):
        while sample > minimum:
            cutoff = comb(n, sample - 1) * (_SCALE - level) // _SCALE
            if k < n and _retained(n, sample - 1, reserve, k + 1, cutoff):
                break
            sample -= 1
        # The first K at which a sample becomes feasible is its actual
        # upper endpoint. Later occurrences cannot improve the objective.
        if previous != sample:
            yield k - floor, sample
            previous = sample
        if sample == minimum:
            break


def _solve(sites, level, floors, slack):
    # For each exact accumulated excess keep the best prefix under the
    # objective (total reviews, then lexicographic sample vector). Any
    # continuation feasible for a discarded prefix also fits its replacement.
    states = {0: (0, ())}
    for site, floor in zip(sites, floors, strict=True):
        options = list(_choices(site, level, floor, slack))
        following = {}
        for used, (cost, samples) in states.items():
            for excess, sample in options:
                key = used + excess
                if key > slack:
                    break
                candidate = cost + sample, samples + (sample,)
                if key not in following or candidate < following[key]:
                    following[key] = candidate
        states = following
    return min(states.values())


def allocate_reviews(sites: list[dict], max_total: int, confidence_bps: int = 9500) -> dict:
    """Minimize total fixed reviews to meet a conditional family upper count.

    Each site's reserve counts possible events, including all missing and
    uncertain reviews. This does not predict how often a reserve will hold.
    Choose the inputs before sampling, never in response to review outcomes.
    """
    if type(sites) is not list:
        raise ValueError("expected a list of site constraints")
    budget = family_budget(len(sites), confidence_bps)
    for site in sites:
        _validate(site)
    _integer(max_total, 0, min(512, sum(s["population"] for s in sites)), "max_total")
    level = budget["site_confidence_bps"]
    floors = [
        upper_total(s["population"], s["capacity"], s["reserve"], level) for s in sites
    ]
    slack = max_total - sum(floors)
    result = {
        "schema": "lurebench-audit-allocation-v1", "budget": budget,
        "max_total": max_total, "feasible": slack >= 0,
        "capacity_upper_total": sum(floors),
        "minimum_reviews": None, "projected_upper_total": None, "sites": [],
    }
    if slack < 0:
        return result

    cost, samples = _solve(sites, level, floors, slack)
    rows = [
        dict(site, sample=sample, upper_total=upper_total(
            site["population"], sample, site["reserve"], level
        ))
        for site, sample in zip(sites, samples, strict=True)
    ]
    result.update(minimum_reviews=cost, sites=rows,
                  projected_upper_total=sum(r["upper_total"] for r in rows))
    return result
