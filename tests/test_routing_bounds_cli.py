"""Offline routing-bounds CLI contracts using synthetic counts."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from lurebench import cli
from lurebench.finite_audit import audit_bound

UNROUTED = ["--unrouted", "10", "5", "1", "2"]
ROUTED = ["--routed", "2", "3", "1"]


class TestRoutingBoundsCLI(unittest.TestCase):
    def _run(self, flags, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = cli.main(["routing-bounds", *flags])
            except SystemExit as exc:  # argparse errors and --help
                status = exc.code
        self.assertEqual(status, expected, flags)
        if expected:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue().strip())
            self.assertNotIn("Traceback", err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
        return out.getvalue()

    def test_default_report(self):
        self.assertEqual(json.loads(self._run([*UNROUTED, *ROUTED])), {
            "schema": "lurebench-routing-bounds-v1",
            "bound": audit_bound(10, 5, 1, 2),
            "processed": 16,
            "routed": {"fraud": 2, "benign": 3, "unresolved": 1},
            "counts": {
                "tp": {"low": 2, "high": 3},
                "fp": {"low": 3, "high": 4},
                "fn": {"low": 1, "high": 8},
                "tn": {"low": 2, "high": 9},
            },
            "rates": {
                "recall": {
                    "low": {"numerator": 1, "denominator": 5},
                    "high": {"numerator": 3, "denominator": 4},
                    "undefined_possible": False,
                },
                "false_positive_rate": {
                    "low": {"numerator": 1, "denominator": 4},
                    "high": {"numerator": 2, "denominator": 3},
                    "undefined_possible": False,
                },
                "precision": {
                    "low": {"numerator": 1, "denominator": 3},
                    "high": {"numerator": 1, "denominator": 2},
                    "undefined_possible": False,
                },
            },
        })

    def test_custom_confidence_and_routed_limit(self):
        flags = ["--routed", "1", "9998", "1", *UNROUTED, "--confidence-bps=5000"]
        result = json.loads(self._run(flags))
        self.assertEqual(result["processed"], 10010)
        self.assertEqual(result["bound"], audit_bound(10, 5, 1, 2, 5000))
        self.assertEqual(result["counts"]["fn"], {"low": 1, "high": 6})

    def test_no_referrals_distinguishes_undefined_from_zero(self):
        flags = ["--unrouted", "1", "1", "0", "1", "--routed", "0", "0", "0"]
        rates = json.loads(self._run(flags))["rates"]
        zero = {"numerator": 0, "denominator": 1}
        for name in ("recall", "false_positive_rate"):
            self.assertEqual(rates[name], {"low": zero, "high": zero, "undefined_possible": True})
        self.assertEqual(rates["precision"], {
            "low": None, "high": None, "undefined_possible": True,
        })

    def test_invalid_counts_and_confidence(self):
        for flags in [
            ["--unrouted", "10001", "1", "0", "0", *ROUTED],
            ["--unrouted", "5", "6", "0", "0", *ROUTED],
            ["--unrouted", "5", "3", "2", "2", *ROUTED],
            [*UNROUTED, "--routed", "1", "9999", "1"],
            [*UNROUTED, *ROUTED, "--confidence-bps", "0"],
            [*UNROUTED, *ROUTED, "--confidence-bps", "10000"],
        ]:
            with self.subTest(flags=flags):
                self._run(flags, 2)

    def test_required_singleton_flags_and_integer_counts(self):
        for flags in [
            UNROUTED, ROUTED, [*UNROUTED[:-1], *ROUTED], [*UNROUTED, *ROUTED[:-1]],
            [*UNROUTED, *ROUTED, "0"], [*UNROUTED, *ROUTED, "--input", "counts.json"],
            ["--unroute", *UNROUTED[1:], *ROUTED], [*UNROUTED, "--route", *ROUTED[1:]],
            [*UNROUTED, *ROUTED, "--confidence-bp", "9500"],
            [*UNROUTED, *ROUTED, *UNROUTED], [*UNROUTED, *ROUTED, *ROUTED],
            [*UNROUTED, *ROUTED, "--confidence-bps", "9500", "--confidence-bps=9500"],
            [*UNROUTED, *ROUTED, "--confidence-bps", "True"],
        ]:
            with self.subTest(flags=flags):
                self._run(flags, 2)
        for group, other in ((UNROUTED, ROUTED), (ROUTED, UNROUTED)):
            for i in range(1, len(group)):
                for value in ("1.5", "-1"):
                    with self.subTest(flag=group[0], index=i, value=value):
                        self._run([*group[:i], value, *group[i + 1:], *other], 2)

    def test_help_explains_scope(self):
        help_text = " ".join(self._run(["--help"]).lower().split())
        self.assertIn("processed unique cases", help_text)
        self.assertIn("high and review are referrals; low is unrouted", help_text)
        self.assertIn("simple random sample without replacement", help_text)
        self.assertIn("missing and uncertain labels as unresolved", help_text)
