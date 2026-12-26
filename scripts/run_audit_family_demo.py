"""Compare simultaneous audit limits with an invalid pooled calculation offline."""

import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lurebench.audit_family import family_bound  # noqa: E402
from lurebench.finite_audit import audit_bound  # noqa: E402


def run() -> dict:
    sites = [
        {"population": 100, "sample": 100},
        {"population": 400, "sample": 390},
        {"population": 500, "sample": 10},
    ]
    rows = [dict(site, confirmed=0, unresolved=0) for site in sites]
    clear = family_bound(rows)
    unresolved = family_bound([*rows[:-1], dict(rows[-1], unresolved=1)])
    totals = clear["totals"]
    # Counterexample only: the 500 selections were NOT one simple random sample.
    pooled = audit_bound(totals["population"], totals["sample"], 0, 0,
                         confidence_bps=clear["budget"]["confidence_bps"])
    return {
        "schema": "lurebench-audit-family-demo-v1",
        "synthetic": True,
        "sites": sites,
        "budget": clear["budget"],
        "all_clear": {
            "site_upper_totals": [b["upper_total"] for b in clear["bounds"]],
            "totals": totals,
            "invalid_pooled_upper_total": pooled["upper_total"],
        },
        "one_unresolved_at_last_site": {
            "site_upper_totals": [b["upper_total"] for b in unresolved["bounds"]],
            "totals": unresolved["totals"],
        },
        "warning": (
            "The last site holds half the population but only 10 of 500 selections. "
            "Pooling is invalid. Sum the site limits and divide by the total population."
        ),
        "assumptions": (
            "Freeze disjoint sites, sample sizes and confidence before outcomes. Draw one "
            "simple random sample without replacement per site. Clearances must be accurate; "
            "count missing and uncertain reviews as possible events. No independence between "
            "sites is required. No claim about recall, future risk or provenance."
        ),
    }


def main() -> int:
    if len(sys.argv) != 1:
        print("usage: run_audit_family_demo.py", file=sys.stderr)
        return 2
    print(json.dumps(run(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
