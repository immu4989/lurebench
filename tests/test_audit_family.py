"""Exact simultaneous bounds for fixed, disjoint finite audit populations."""

from itertools import combinations, permutations, product

import pytest

from lurebench.audit_family import family_bound, family_budget


def _row(population, sample, confirmed=0, unresolved=0):
    return dict(population=population, sample=sample, confirmed=confirmed, unresolved=unresolved)


@pytest.mark.parametrize("sites", range(2, 33))
def test_equal_budget_and_last_representable_confidence(sites):
    for confidence in (1, 9500, 10_000 - sites):
        share, remainder = divmod(10_000 - confidence, sites)
        budget = family_budget(sites, confidence_bps=confidence)
        assert budget == {
            "sites": sites,
            "confidence_bps": confidence,
            "site_confidence_bps": 10_000 - share,
            "coverage_floor_bps": confidence + remainder,
            "unused_alpha_bps": remainder,
        }
        assert all(type(v) is int for v in budget.values())

    # Even censuses must get at least one basis point apiece.
    with pytest.raises(ValueError):
        family_budget(sites, 10_001 - sites)
    with pytest.raises(ValueError):
        family_bound([_row(1, 1) for _ in range(sites)], 10_001 - sites)


def test_default_unequal_draws_census_and_complete_nonresponse():
    rows = [_row(10, 5, 0, 1), _row(4, 4, 1, 1), _row(16, 1, 0, 1)]
    budget = {
        "sites": 3, "confidence_bps": 9500, "site_confidence_bps": 9834,
        "coverage_floor_bps": 9502, "unused_alpha_bps": 2,
    }
    assert family_budget(3) == budget
    # At K=6, exactly 6 of 252 draws have <=1 event. This survives 166 bps
    # but not the 250 bps that dropping the census from the split would give.
    bounds = [
        {
            "schema": "lurebench-finite-audit-v1", **row, "confidence_bps": 9834,
            "possible": possible, "cleared": cleared, "upper_total": upper,
            "upper_fraction": {"numerator": upper, "denominator": row["population"]},
        }
        for row, possible, cleared, upper in [
            (rows[0], 1, 4, 6), (rows[1], 2, 2, 2), (rows[2], 1, 0, 16),
        ]
    ]
    result = family_bound(rows)
    assert result == {
        "schema": "lurebench-audit-family-v1",
        "budget": budget,
        "bounds": bounds,
        "totals": {
            "population": 30, "sample": 10, "confirmed": 1, "unresolved": 3,
            "cleared": 6, "possible": 4, "upper_total": 24,
            "upper_fraction": {"numerator": 24, "denominator": 30},
        },
    }
    for counts in [*result["bounds"], result["totals"]]:
        numeric = counts.keys() - {"schema", "upper_fraction"}
        assert all(type(counts[key]) is int for key in numeric)
        assert all(type(v) is int for v in counts["upper_fraction"].values())


def test_population_cap_is_per_site_and_equal_rows_are_distinct_sites():
    result = family_bound([_row(10_000, 10_000, 1, 2) for _ in range(32)], 9968)
    assert len(result["bounds"]) == 32
    assert all(b["confidence_bps"] == 9999 for b in result["bounds"])
    assert result["totals"] == {
        "population": 320_000, "sample": 320_000, "confirmed": 32, "unresolved": 64,
        "cleared": 319_904, "possible": 96, "upper_total": 96,
        "upper_fraction": {"numerator": 96, "denominator": 320_000},
    }


@pytest.mark.parametrize("confidence,expected", [(1, [0, 80, 40]), (9500, [1, 118, 59])])
def test_unused_alpha_is_not_redistributed_to_any_site(confidence, expected):
    # For the one-unit draws the clean probability is (N-K)/N. For the
    # near-census it is 1/60 at K=1 and zero above. At default confidence
    # all three limits rely on 166/10000 < 1/60 < 167/10000.
    rows = [_row(60, 59), _row(120, 1), _row(60, 1)]
    result = family_bound(rows, confidence)
    assert result["budget"] == family_budget(3, confidence)
    assert [b["upper_total"] for b in result["bounds"]] == expected
    assert result["totals"]["upper_fraction"] == {"numerator": sum(expected), "denominator": 240}


@pytest.mark.parametrize("confidence,expected", [(5999, [3, 0]), (6000, [3, 0]), (6001, [4, 1])])
def test_strict_tail_ties_after_integer_split(confidence, expected):
    # With four events in six, 4/20 triples have <=1 event. With one event
    # in five, 1/5 quadruples are clean. Both ties must be excluded at 2000 bps.
    for confirmed in (0, 1):
        rows = [_row(6, 3, confirmed, 1 - confirmed), _row(5, 4)]
        result = family_bound(rows, confidence_bps=confidence)
        assert [b["upper_total"] for b in result["bounds"]] == expected
        assert result["totals"]["upper_total"] == sum(expected)


def test_simultaneous_coverage_under_every_pairing_of_small_draws():
    # Two disjoint five-unit sites, sampling one and four units respectively.
    # A uniform choice of a paired draw gives both sites uniform marginals,
    # even with perfect dependence. Enumerate all bijections and true totals.
    left = list(combinations(range(5), 1))
    right = list(combinations(range(5), 4))
    limits = {}
    for x, y in product(range(2), range(5)):
        report = family_bound([_row(5, 1, x), _row(5, 4, y)], 5999)
        assert report["budget"]["coverage_floor_bps"] == 6000
        a, b = (bound["upper_total"] for bound in report["bounds"])
        assert report["totals"]["upper_total"] == a + b
        limits[x, y] = a, b
    worst = len(left)
    for k, h in product(range(6), repeat=2):
        # Label the first k and h units at the respective sites as events.
        xs = [sum(i < k for i in draw) for draw in left]
        ys = [sum(i < h for i in draw) for draw in right]
        for pairing in permutations(ys):
            covered = 0
            for x, y in zip(xs, pairing, strict=True):
                a, b = limits[x, y]
                covered += a >= k and b >= h
            assert 10_000 * covered >= 6000 * len(left), (k, h, pairing)
            worst = min(worst, covered)
    # Disjoint miss events can attain the rounded floor, not the product
    # of the two marginal confidence levels.
    assert worst == 3


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _IntSubclass(1), 1.0, "1", None])
def test_every_count_requires_a_plain_int(bad):
    # Replacing any one field with a plain 1 would be valid.
    row = _row(5, 1)
    for field in row:
        with pytest.raises(ValueError):
            family_bound([row, {**row, field: bad}])


@pytest.mark.parametrize("sites", [-1, 0, 1, 33, True, _IntSubclass(2), 2.0, "2", None])
def test_invalid_site_count(sites):
    with pytest.raises(ValueError):
        family_budget(sites)


@pytest.mark.parametrize("bad", [
    -1, 0, 10_000, True, False, _IntSubclass(9500), 9500.0, "9500", None,
])
def test_invalid_confidence(bad):
    with pytest.raises(ValueError):
        family_budget(2, bad)
    with pytest.raises(ValueError):
        family_bound([_row(5, 1), _row(4, 2)], bad)


@pytest.mark.parametrize("rows", [
    None, "ab", {}, [], [_row(1, 1)], [_row(1, 1) for _ in range(33)],
    (_row(1, 1), _row(2, 1)), [_row(1, 1), None], [_row(1, 1), list(_row(2, 1).items())],
])
def test_requires_list_of_two_to_thirty_two_dicts(rows):
    with pytest.raises(ValueError):
        family_bound(rows)


def test_row_keys_are_exact_and_cannot_override_confidence():
    row = _row(5, 3, 1, 1)
    for field in row:
        with pytest.raises(ValueError):
            family_bound([row, {k: v for k, v in row.items() if k != field}])
    for extra in ({"confidence_bps": 9500}, {"cleared": 1}, {"site": "one"}):
        with pytest.raises(ValueError):
            family_bound([{**row, **extra}, row])


@pytest.mark.parametrize("bad", [
    _row(0, 1), _row(10_001, 1), _row(5, 0), _row(5, -1), _row(5, 6),
    _row(5, 3, -1, 1), _row(5, 3, 1, -1), _row(5, 3, 4), _row(5, 3, 0, 4),
    _row(5, 3, 2, 2),
])
def test_invalid_counts_cannot_be_offset_by_another_site(bad):
    with pytest.raises(ValueError):
        family_bound([_row(10, 6, 2, 1), bad])
