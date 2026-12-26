"""Check routing intervals against every label completion of small frozen frames."""

from fractions import Fraction
from itertools import product

import pytest

from lurebench.finite_audit import audit_bound
from lurebench.routing_bounds import routing_bounds


def _splits(size):
    for fraud in range(size + 1):
        for benign in range(size - fraud + 1):
            yield fraud, benign, size - fraud - benign


def _completions(fraud, benign, unknown):
    return {
        (fraud + labels.count(1), benign + labels.count(0))
        for labels in product((0, 1), repeat=unknown)
    }


def _tables(bound, routed):
    # Both unreviewed and unresolved low cases can take either label, subject
    # to the one audit limit. A pending referral stays routed either way.
    unknown = bound["population"] - bound["sample"] + bound["unresolved"]
    low = _completions(bound["confirmed"], bound["cleared"], unknown)
    return [
        (tp, fp, fn, tn)
        for (tp, fp), (fn, tn) in product(_completions(*routed), low)
        if fn <= bound["upper_total"]
    ]


def _endpoint(value):
    if value is None:
        return None
    return {"numerator": value.numerator, "denominator": value.denominator}


def _rate(pairs):
    values = {Fraction(num, den) if den else None for num, den in pairs}
    defined = values - {None}
    return {
        "low": _endpoint(min(defined, default=None)),
        "high": _endpoint(max(defined, default=None)),
        "undefined_possible": None in values,
    }


def _expected_counts(tables):
    columns = zip(*tables, strict=True)
    return {
        key: {"low": min(column), "high": max(column)}
        for key, column in zip(("tp", "fp", "fn", "tn"), columns, strict=True)
    }


def _expected_rates(tables):
    return {
        "recall": _rate((tp, tp + fn) for tp, _, fn, _ in tables),
        "false_positive_rate": _rate((fp, fp + tn) for _, fp, _, tn in tables),
        "precision": _rate((tp, tp + fp) for tp, fp, _, _ in tables),
    }


@pytest.mark.parametrize("population,sample", [
    (n, sample) for n in range(1, 5) for sample in range(1, n + 1)
])
@pytest.mark.parametrize("confidence_bps", [5000, 9500])
def test_every_small_frame(population, sample, confidence_bps):
    referrals = [split for size in range(4) for split in _splits(size)]
    for confirmed, _, unresolved in _splits(sample):
        args = population, sample, confirmed, unresolved
        bound = audit_bound(*args, confidence_bps)
        for routed in referrals:
            fraud, benign, pending = routed
            report = routing_bounds(
                *args, routed_fraud=fraud, routed_benign=benign,
                routed_unresolved=pending, confidence_bps=confidence_bps,
            )
            tables = _tables(bound, routed)
            assert report == {
                "schema": "lurebench-routing-bounds-v1",
                "bound": bound,
                "processed": population + sum(routed),
                "routed": {"fraud": fraud, "benign": benign, "unresolved": pending},
                "counts": _expected_counts(tables),
                "rates": _expected_rates(tables),
            }, (args, routed)


def test_pending_review_can_be_the_only_fraud():
    result = routing_bounds(2, 2, 0, 0, routed_fraud=0, routed_benign=1, routed_unresolved=1)
    zero = {"numerator": 0, "denominator": 1}
    one = {"numerator": 1, "denominator": 1}
    half = {"numerator": 1, "denominator": 2}
    third = {"numerator": 1, "denominator": 3}
    assert result["bound"] == audit_bound(2, 2, 0, 0)
    assert result["rates"] == {
        "recall": {"low": one, "high": one, "undefined_possible": True},
        "false_positive_rate": {"low": third, "high": half, "undefined_possible": False},
        "precision": {"low": zero, "high": half, "undefined_possible": False},
    }


def test_no_referrals_or_benign_cases():
    report = routing_bounds(2, 2, 2, 0, routed_fraud=0, routed_benign=0, routed_unresolved=0)
    undefined = {"low": None, "high": None, "undefined_possible": True}
    zero = {"numerator": 0, "denominator": 1}
    assert report["rates"] == {
        "recall": {"low": zero, "high": zero, "undefined_possible": False},
        "false_positive_rate": undefined,
        "precision": undefined,
    }


def test_routed_limit_is_separate_from_unrouted_limit():
    result = routing_bounds(
        10_000, 10_000, 1, 0, routed_fraud=1, routed_benign=9998, routed_unresolved=1,
    )
    assert result["processed"] == 20_000


def test_counts_and_fractions_are_plain_ints_and_flags_are_bools():
    report = routing_bounds(2, 2, 0, 1, routed_fraud=0, routed_benign=0, routed_unresolved=1)
    assert type(report["processed"]) is int
    assert all(type(v) is int for v in report["routed"].values())
    for interval in report["counts"].values():
        assert all(type(v) is int for v in interval.values())
    for rate in report["rates"].values():
        assert type(rate["undefined_possible"]) is bool
        for key in ("low", "high"):
            assert all(type(v) is int for v in rate[key].values())


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _IntSubclass(1), 1.0, "1", None])
def test_every_argument_requires_a_plain_int(bad):
    args = dict(population=5, sample=1, confirmed=0, unresolved=0, routed_fraud=0,
                routed_benign=0, routed_unresolved=0, confidence_bps=9500)
    for key in args:
        with pytest.raises(ValueError):
            routing_bounds(**{**args, key: bad})


@pytest.mark.parametrize("fraud,benign,pending", [
    (-1, 1, 1), (1, -1, 1), (1, 1, -1), (4000, 4000, 2001),
])
def test_invalid_referrals(fraud, benign, pending):
    with pytest.raises(ValueError):
        routing_bounds(5, 1, 0, 0, routed_fraud=fraud, routed_benign=benign,
                       routed_unresolved=pending)


@pytest.mark.parametrize("args,bps", [
    ((0, 1, 0, 0), 9500), ((10_001, 1, 0, 0), 9500),
    ((5, 0, 0, 0), 9500), ((5, 6, 0, 0), 9500),
    ((5, 3, -1, 1), 9500), ((5, 3, 1, -1), 9500), ((5, 3, 2, 2), 9500),
    ((5, 1, 0, 0), 0), ((5, 1, 0, 0), 10_000),
])
def test_invalid_audit(args, bps):
    with pytest.raises(ValueError):
        routing_bounds(*args, routed_fraud=1, routed_benign=1, routed_unresolved=0,
                       confidence_bps=bps)
