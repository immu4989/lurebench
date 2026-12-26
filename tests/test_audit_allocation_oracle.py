"""Exhaustive fixed-reserve plans for small simultaneous audits."""

from itertools import product
from math import comb

import pytest

from lurebench.audit_allocation import allocate_reviews


def _upper(population, sample, reserve, alpha_bps):
    # Count subsets directly for every possible population total. Equality
    # with the site's error allowance excludes that total.
    draws = comb(population, sample)
    retained = []
    for total in range(population + 1):
        tail = sum(
            comb(total, events) * comb(population - total, sample - events)
            for events in range(reserve + 1)
        )
        if 10_000 * tail > alpha_bps * draws:
            retained.append(total)
    return max(retained)


@pytest.mark.parametrize("specs, confidence_bps", [
    # At capacity, tails of 4/20 (four events) and 1/5 (one event)
    # tie at 2000 bps. Target 3 becomes infeasible at 6001.
    (((6, 3, 1), (5, 4, 0)), 5999),
    (((6, 3, 1), (5, 4, 0)), 6000),
    (((6, 3, 1), (5, 4, 0)), 6001),
    # Bounds (6, 4) and (20, 19, 16): greedy takes five reviews for
    # target 22 instead of (1, 3). At 25, (1, 2) beats the tighter (2, 1).
    (((7, 2, 0), (20, 3, 1)), 9000),
    (((20, 3, 1), (7, 2, 0)), 9000),
    # One clean draw from 60 retains 59 at 166 bps but not at 167.
    (((60, 1, 0), (8, 6, 2), (1, 1, 0)), 9500),
    (((9, 6, 3), (12, 10, 10), (7, 7, 0)), 1),
    (((4, 4, 0),) * 4, 9500),
    (((8, 5, 1), (6, 4, 2), (10, 6, 0), (5, 5, 3)), 5001),
    (((8, 5, 1), (6, 4, 2), (10, 6, 0), (5, 5, 3)), 9996),
])
def test_all_targets_against_exhaustive_plans(specs, confidence_bps):
    count = len(specs)
    alpha, unused = divmod(10_000 - confidence_bps, count)
    budget = {
        "sites": count,
        "confidence_bps": confidence_bps,
        "site_confidence_bps": 10_000 - alpha,
        "coverage_floor_bps": confidence_bps + unused,
        "unused_alpha_bps": unused,
    }
    sites = [dict(population=n, capacity=h, reserve=r) for n, h, r in specs]
    bounds = [
        {s: _upper(n, s, r, alpha) for s in range(max(1, r), h + 1)}
        for n, h, r in specs
    ]
    projected = {
        samples: sum(table[s] for table, s in zip(bounds, samples, strict=True))
        for samples in product(*bounds)
    }
    capacities = tuple(site["capacity"] for site in sites)
    for target in range(sum(site["population"] for site in sites) + 1):
        best = min(
            (samples for samples, upper in projected.items() if upper <= target),
            key=lambda samples: (sum(samples), samples),
            default=None,
        )
        expected = {
            "schema": "lurebench-audit-allocation-v1",
            "budget": budget,
            "max_total": target,
            "feasible": best is not None,
            "capacity_upper_total": projected[capacities],
            "minimum_reviews": sum(best) if best is not None else None,
            "projected_upper_total": projected.get(best),
            "sites": [] if best is None else [
                {**site, "sample": s, "upper_total": table[s]}
                for site, s, table in zip(sites, best, bounds, strict=True)
            ],
        }
        assert allocate_reviews(sites, target, confidence_bps) == expected, target
        if confidence_bps == 9500:
            assert allocate_reviews(sites, target) == expected, target
