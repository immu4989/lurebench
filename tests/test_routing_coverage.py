"""Exact joint coverage over random draws, without a model for missing reviews."""

from collections import Counter
from functools import cache
from itertools import combinations, product
from math import comb

import pytest

from lurebench.routing_bounds import routing_bounds


def _truth(fraud, benign):
    # Case order is immaterial: the sample is uniform over distinct positions.
    return ("fraud",) * fraud + ("benign",) * benign


@cache
def _reviews(labels):
    # Only final decisions reveal truth. Collapse equivalent inputs, never draws.
    return {
        (review.count("fraud"), review.count("benign"),
         review.count("missing") + review.count("uncertain"))
        for review in product(*((label, "missing", "uncertain") for label in labels))
    }


def _covers_rate(interval, numerator, denominator):
    if not denominator:
        return interval["undefined_possible"] is True
    low, high = interval["low"], interval["high"]
    # A defined truth still needs numeric coverage when undefined is also possible.
    return (
        low is not None and high is not None
        and low["numerator"] * denominator <= numerator * low["denominator"]
        and numerator * high["denominator"] <= high["numerator"] * denominator
    )


def _covers_jointly(report, tp, fp, fn, tn):
    counts, rates = report["counts"], report["rates"]
    truth = {"tp": tp, "fp": fp, "fn": fn, "tn": tn}
    return (
        all(counts[k]["low"] <= v <= counts[k]["high"] for k, v in truth.items())
        and _covers_rate(rates["recall"], tp, tp + fn)
        and _covers_rate(rates["false_positive_rate"], fp, fp + tn)
        and _covers_rate(rates["precision"], tp, tp + fp)
    )


@pytest.mark.parametrize("confidence_bps", [5000, 9500, 9501])
def test_joint_coverage_under_arbitrary_incomplete_reviews(confidence_bps):
    @cache
    def report(population, sample, audit, routed):
        confirmed, cleared, unresolved = audit
        fraud, benign, pending = routed
        result = routing_bounds(
            population, sample, confirmed, unresolved, routed_fraud=fraud,
            routed_benign=benign, routed_unresolved=pending, confidence_bps=confidence_bps,
        )
        rates = result["rates"]
        assert rates["recall"]["undefined_possible"] is (confirmed + fraud == 0)
        assert rates["false_positive_rate"]["undefined_possible"] is (cleared + benign == 0)
        assert rates["precision"]["undefined_possible"] is (sum(routed) == 0)
        return result

    referrals = [
        (tp, size - tp, review)
        for size in range(4)
        for tp in range(size + 1)
        for review in _reviews(_truth(tp, size - tp))
    ]
    # Six cases allow a 1-in-20 miss at exactly 95% confidence.
    for population in range(1, 7):
        for sample in range(1, population + 1):
            for fn in range(population + 1):
                tn = population - fn
                draws = Counter(combinations(_truth(fn, tn), sample))
                covered = 0
                for draw, weight in draws.items():
                    # Require coverage even if the review pattern depends on the draw.
                    # Never average over reviews or give each metric its own miss budget.
                    success = True
                    for audit, (tp, fp, routed) in product(_reviews(draw), referrals):
                        result = report(population, sample, audit, routed)
                        joint = _covers_jointly(result, tp, fp, fn, tn)
                        assert joint == (fn <= result["bound"]["upper_total"]), (
                            tp, fp, fn, tn, draw, audit, routed, result,
                        )
                        success &= joint
                    if success:
                        covered += weight
                total = comb(population, sample)
                assert 10_000 * covered >= confidence_bps * total, (
                    population, sample, fn, covered, total,
                )
