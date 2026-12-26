"""Regression for the unequal selection probabilities in docs/AUDIT_FAMILY.md."""

from math import comb

from lurebench.audit_family import family_bound
from lurebench.finite_audit import audit_bound


def test_pooling_would_exclude_a_true_total_more_than_one_time_in_three():
    sites = [
        dict(population=100, sample=100, confirmed=0, unresolved=0),
        dict(population=900, sample=50, confirmed=0, unresolved=0),
    ]
    assert audit_bound(1000, 150, 0, 0)["upper_total"] == 18
    # Put 19 events in the second site and none in the census. Missing
    # every event then guarantees noncoverage by the pooled procedure.
    assert 3 * comb(900 - 19, 50) > comb(900, 50)
    family = family_bound(sites)
    assert [b["upper_total"] for b in family["bounds"]] == [0, 62]
    assert 40 * comb(900 - 62, 50) >= comb(900, 50) > 40 * comb(900 - 63, 50)
    sites[1]["unresolved"] = 1
    assert family_bound(sites)["totals"]["upper_total"] == 93
