"""Offline CLI contracts for planning simultaneous reviews before any draws."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from lurebench import cli
from lurebench.audit_family import family_budget

SITES = ["--site", "3", "2", "1", "--site", "2", "2", "0"]
TARGET = ["--max-total", "3"]


class TestAuditAllocationCLI(unittest.TestCase):
    def _run(self, flags, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = cli.main(["audit-allocate", *flags])
            except SystemExit as exc:  # argparse errors and --help
                status = exc.code
        self.assertEqual(status, expected, flags)
        if expected == 2:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue().strip())
            self.assertNotIn("Traceback", err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
        return out.getvalue()

    def test_feasible_preserves_site_order_and_default_confidence(self):
        # Both (1, 2) and (2, 1) attain 3. The first site gets the smaller sample.
        self.assertEqual(json.loads(self._run([*SITES, *TARGET])), {
            "schema": "lurebench-audit-allocation-v1",
            "budget": family_budget(2),
            "max_total": 3,
            "feasible": True,
            "capacity_upper_total": 2,
            "minimum_reviews": 3,
            "projected_upper_total": 3,
            "sites": [
                {"population": 3, "capacity": 2, "reserve": 1, "sample": 1, "upper_total": 3},
                {"population": 2, "capacity": 2, "reserve": 0, "sample": 2, "upper_total": 0},
            ],
        })

    def test_infeasible_still_prints_json_at_last_usable_basis_point(self):
        flags = [*SITES, "--max-total=1", "--confidence-bps=9998"]
        self.assertEqual(json.loads(self._run(flags, 1)), {
            "schema": "lurebench-audit-allocation-v1",
            "budget": family_budget(2, 9998),
            "max_total": 1,
            "feasible": False,
            "capacity_upper_total": 2,
            "minimum_reviews": None,
            "projected_upper_total": None,
            "sites": [],
        })

    def test_invalid_constraints_are_usage_errors(self):
        for flags in [
            [*SITES[:4], *TARGET],
            [*SITES, "--max-total", "-1"],
            [*SITES, "--max-total", "6"],
            [*SITES, *TARGET, "--confidence-bps", "9999"],
            [*SITES, *TARGET, "--site", "1001", "1", "0"],
            [*SITES, *TARGET, "--site", "2", "3", "0"],
            [*SITES, *TARGET, "--site", "2", "1", "2"],
        ]:
            with self.subTest(flags=flags):
                self._run(flags, 2)

    def test_required_exact_flags_and_integer_counts(self):
        for flags in [
            TARGET, SITES, [*SITES[:-1], *TARGET], [*SITES, "0", *TARGET],
            ["--sit", *SITES[1:], *TARGET],
            [*SITES, "--max-tot", "3"],
            [*SITES, *TARGET, "--confidence-bp", "9500"],
            [*SITES, *TARGET, "--max-total=3"],
            [*SITES, *TARGET, "--confidence-bps", "9500", "--confidence-bps=9500"],
            [*SITES, "--max-total", "3.0"],
            [*SITES, *TARGET, "--confidence-bps", "True"],
        ]:
            with self.subTest(flags=flags):
                self._run(flags, 2)
        for i in (1, 2, 3):
            with self.subTest(index=i):
                self._run([*SITES[:i], "1.5", *SITES[i + 1:], *TARGET], 2)

    def test_help_limits_the_plan_to_fixed_reserves(self):
        help_text = " ".join(self._run(["--help"]).lower().split())
        self.assertIn("before any draws", help_text)
        self.assertIn("fixed reserves", help_text)
        self.assertIn("confirmed, missing and uncertain", help_text)
        self.assertIn("does not guarantee an outcome", help_text)
        self.assertIn("simple random sample without replacement", help_text)
