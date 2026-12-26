"""Compare synthetic office workloads before any draws, without installed packages."""

import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lurebench.audit_allocation import allocate_reviews  # noqa: E402
from lurebench.finite_audit import upper_total  # noqa: E402


def _equal_sample(sites, target, level):
    """Find the smallest common sample meeting the same fixed-reserve target."""
    first = max(1, max(site["reserve"] for site in sites))
    for sample in range(first, min(site["capacity"] for site in sites) + 1):
        bounds = [upper_total(s["population"], sample, s["reserve"], level) for s in sites]
        if sum(bounds) <= target:
            return {
                "sample_per_office": sample, "reviews": sample * len(sites),
                "site_upper_totals": bounds, "projected_upper_total": sum(bounds),
            }
    raise ValueError("no feasible equal sample for this example")


def _summary(plan):
    return {
        "samples": [s["sample"] for s in plan["sites"]],
        "minimum_reviews": plan["minimum_reviews"],
        "site_upper_totals": [s["upper_total"] for s in plan["sites"]],
        "projected_upper_total": plan["projected_upper_total"],
    }


def run() -> dict:
    sites = [
        {"population": 100, "capacity": 100, "reserve": 1},
        {"population": 150, "capacity": 100, "reserve": 1},
        {"population": 1000, "capacity": 150, "reserve": 3},
    ]
    target = 100
    fixed = allocate_reviews(sites, target)
    zero = allocate_reviews([dict(s, reserve=0) for s in sites], target)
    baseline = _equal_sample(sites, target, fixed["budget"]["site_confidence_bps"])
    reduced = [*sites[:-1], dict(sites[-1], capacity=90)]
    short = allocate_reviews(reduced, target)
    return {
        "schema": "lurebench-audit-allocation-demo-v1",
        "synthetic": True,
        "offices": sites,
        "max_total": target,
        "budget": fixed["budget"],
        "fixed_reserve": _summary(fixed),
        "equal_sample_baseline": baseline,
        "reviews_saved_vs_equal": baseline["reviews"] - fixed["minimum_reviews"],
        "zero_reserve": _summary(zero),
        "reduced_staffing": {
            "capacities": [s["capacity"] for s in reduced],
            "feasible": short["feasible"],
            "capacity_upper_total": short["capacity_upper_total"],
        },
        "assumptions": (
            "Choose one plan before any draws. Take a fixed simple random sample without "
            "replacement in each disjoint office. Count confirmed, missing and uncertain "
            "reviews against each reserve. Only the zero-reserve scenario changes reserves. "
            "Minimum workload and savings apply only under these fixed assumptions; "
            "no outcome is guaranteed."
        ),
    }


def main() -> int:
    if len(sys.argv) != 1:
        print("usage: run_audit_allocation_demo.py", file=sys.stderr)
        return 2
    print(json.dumps(run(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
