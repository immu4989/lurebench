"""Simultaneous audit limits for fixed, disjoint finite populations.

Each site's sample must be simple random without replacement. Dependence
*between* samples does not invalidate the union bound. The operator must
establish the partition, sampling design and validity of the clearances.
"""

from __future__ import annotations

from .finite_audit import _SCALE, _integer, audit_bound

MAX_SITES = 32
_FIELDS = {"population", "sample", "confirmed", "unresolved"}


def family_budget(sites: int, confidence_bps: int = 9500) -> dict:
    """Choose identical site confidence levels before seeing the results.

    Round the allowed error down, not the confidence. No leftover basis
    points are reassigned after observing the data, even for a census.
    """
    _integer(sites, 2, MAX_SITES, "sites")
    _integer(confidence_bps, 1, _SCALE - 1, "confidence_bps")
    allowance, unused = divmod(_SCALE - confidence_bps, sites)
    if not allowance:
        raise ValueError("family error budget must allow at least one basis point per site")
    return {
        "sites": sites, "confidence_bps": confidence_bps,
        "site_confidence_bps": _SCALE - allowance,
        "coverage_floor_bps": confidence_bps + unused,
        "unused_alpha_bps": unused,
    }


def family_bound(rows: list[dict], confidence_bps: int = 9500) -> dict:
    """Bound the sum of all site totals, never treating the samples as one draw.

    If every site count is below or equal to its limit, their sum is too.
    The probability of any exception is at most the sum of site error
    allowances. Missing and uncertain selections count against each site.
    """
    if type(rows) is not list:
        raise ValueError("expected a list of site count records")
    budget = family_budget(len(rows), confidence_bps)
    bounds = []
    for row in rows:
        if type(row) is not dict or row.keys() != _FIELDS:
            raise ValueError("each site requires population, sample, confirmed and unresolved")
        bounds.append(audit_bound(**row, confidence_bps=budget["site_confidence_bps"]))
    totals = {
        key: sum(bound[key] for bound in bounds)
        for key in ("population", "sample", "confirmed", "unresolved",
                    "cleared", "possible", "upper_total")
    }
    totals["upper_fraction"] = {
        "numerator": totals["upper_total"], "denominator": totals["population"],
    }
    return {
        "schema": "lurebench-audit-family-v1", "budget": budget,
        "bounds": bounds, "totals": totals,
    }
