"""Independent exact checks for the synthetic 900 + 100 referral worksheet."""

from fractions import Fraction
from math import comb

from lurebench.routing_bounds import routing_bounds


def _tail(total, possible):
    # Count samples with zero or (when allowed) one fraud among the 50 draws.
    ways = comb(900 - total, 50) + possible * total * comb(900 - total, 49)
    return Fraction(ways, comb(900, 50))


def _rate(low, high):
    return {
        "low": {"numerator": low.numerator, "denominator": low.denominator},
        "high": {"numerator": high.numerator, "denominator": high.denominator},
        "undefined_possible": False,
    }


def test_worksheet_clean_missing_and_confirmed_audit_reviews():
    # A missing review raises the upper limit just like a confirmation, but not the floor.
    for confirmed, missing, upper in [(0, 0, 50), (0, 1, 80), (1, 0, 80)]:
        possible = confirmed + missing
        assert _tail(upper, possible) > Fraction(1, 20) >= _tail(upper + 1, possible)
        report = routing_bounds(
            900, 50, confirmed, missing, routed_fraud=18, routed_benign=72,
            routed_unresolved=10, confidence_bps=9500,
        )
        assert report["processed"] == 1000
        assert report["bound"]["upper_total"] == upper
        assert report["counts"]["fn"] == {"low": confirmed, "high": upper}
        assert report["counts"]["fp"] == {"low": 72, "high": 82}
        assert report["rates"] == {
            "recall": _rate(Fraction(18, 18 + upper), Fraction(28, 28 + confirmed)),
            "false_positive_rate": _rate(
                Fraction(72, 72 + 900 - confirmed), Fraction(82, 82 + 900 - upper),
            ),
            "precision": _rate(Fraction(18, 100), Fraction(28, 100)),
        }


def test_only_benign_case_cleared_missing_or_absent():
    def fpr(confirmed, missing):
        report = routing_bounds(
            900, 900, confirmed, missing, routed_fraud=100, routed_benign=0, routed_unresolved=0,
        )
        return report["rates"]["false_positive_rate"]

    zero = _rate(Fraction(0), Fraction(0))
    assert fpr(899, 0) == zero
    assert fpr(899, 1) == {**zero, "undefined_possible": True}
    assert fpr(900, 0) == {"low": None, "high": None, "undefined_possible": True}
