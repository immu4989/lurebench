"""Offline CLI contracts for simultaneous audits of synthetic site counts."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from lurebench import cli
from lurebench.finite_audit import audit_bound

BUDGET = ["audit-family-budget", "--sites", "3"]
SITE = ["--site", "10", "5", "1", "2"]
FAMILY = ["audit-family", *SITE, "--site", "4", "4", "0", "1", "--site", "20", "19", "0", "0"]


class TestAuditFamilyCLI(unittest.TestCase):
    def _run(self, argv, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = cli.main(argv)
            except SystemExit as exc:  # argparse errors and --help
                status = exc.code
        self.assertEqual(status, expected, argv)
        if expected:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue().strip())
            self.assertNotIn("Traceback", err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
        return out.getvalue()

    def test_budget_and_ordered_bounds_include_census(self):
        # With one event in 20, a clean sample of 19 has probability exactly 5%.
        for flags, confidence, per_site, unused, upper in [
            ([], 9500, 9834, 2, 10),
            (["--confidence-bps=8500"], 8500, 9500, 0, 9),
        ]:
            with self.subTest(confidence=confidence):
                budget = {
                    "sites": 3, "confidence_bps": confidence, "site_confidence_bps": per_site,
                    "coverage_floor_bps": confidence + unused, "unused_alpha_bps": unused,
                }
                self.assertEqual(json.loads(self._run([*BUDGET, *flags])), budget)
                self.assertEqual(json.loads(self._run([*FAMILY, *flags])), {
                    "schema": "lurebench-audit-family-v1",
                    "budget": budget,
                    "bounds": [
                        audit_bound(10, 5, 1, 2, per_site),
                        audit_bound(4, 4, 0, 1, per_site),
                        audit_bound(20, 19, 0, 0, per_site),
                    ],
                    "totals": {
                        "population": 34, "sample": 28, "confirmed": 1, "unresolved": 3,
                        "cleared": 24, "possible": 4, "upper_total": upper,
                        "upper_fraction": {"numerator": upper, "denominator": 34},
                    },
                })

    def test_site_limits_and_last_usable_basis_point(self):
        census = ["--site", "10000", "10000", "0", "1"]
        for sites in (2, 32):
            with self.subTest(sites=sites):
                family = ["audit-family"] + census * sites
                budget = ["audit-family-budget", "--sites", str(sites)]
                flags = ["--confidence-bps", str(10000 - sites)]
                result = json.loads(self._run([*family, *flags]))
                self.assertEqual(result["budget"], json.loads(self._run([*budget, *flags])))
                self.assertEqual(result["budget"]["site_confidence_bps"], 9999)
                self.assertEqual(len(result["bounds"]), sites)
                self.assertEqual(result["totals"]["upper_fraction"], {
                    "numerator": sites, "denominator": 10000 * sites,
                })
                for argv in (budget, family):
                    self._run([*argv, "--confidence-bps", str(10001 - sites)], 2)

    def test_invalid_site_counts(self):
        for sites in (1, 33):
            with self.subTest(sites=sites):
                self._run(["audit-family-budget", "--sites", str(sites)], 2)
                self._run(["audit-family"] + SITE * sites, 2)
        for counts in [
            ["10001", "1", "0", "0"], ["5", "0", "0", "0"], ["5", "6", "0", "0"],
            ["5", "3", "-1", "0"], ["5", "3", "0", "-1"], ["5", "3", "2", "2"],
        ]:
            with self.subTest(counts=counts):
                self._run(["audit-family", *SITE, "--site", *counts], 2)

    def test_required_exact_integer_arguments(self):
        for base in (BUDGET, FAMILY):
            with self.subTest(command=base[0]):
                self._run([base[0]], 2)
                self._run([*base, "--confidence-bps"], 2)
                self._run([*base, "--confidence-bp", "9500"], 2)
                self._run([*base, "--confidence-bps", "9500", "--confidence-bps=9500"], 2)
                self._run([*base, "--input", "counts.json"], 2)
                for value in ("0", "10000", "9500.0", "True"):
                    self._run([*base, "--confidence-bps", value], 2)
        self._run([*BUDGET, "--sites=3"], 2)
        self._run(["audit-family-budget", "--site", "3"], 2)
        self._run(["audit-family-budget", "--sites"], 2)
        self._run(["audit-family-budget", "--sites", "3.0"], 2)
        self._run([*FAMILY, "--sit", *SITE[1:]], 2)
        self._run(FAMILY[:-1], 2)
        self._run([*FAMILY, "0"], 2)
        for i in range(2, 6):
            with self.subTest(index=i):
                self._run([*FAMILY[:i], "1.5", *FAMILY[i + 1:]], 2)

    def test_help_explains_sampling_scope(self):
        for command in ("audit-family-budget", "audit-family"):
            help_text = " ".join(self._run([command, "--help"]).split())
            self.assertIn("disjoint sites", help_text)
            self.assertIn("before outcomes", help_text)
            self.assertIn("simple random sample without replacement", help_text)
            self.assertIn("Bonferroni", help_text)
            self.assertIn("missing and uncertain", help_text)
            self.assertIn("No independence across sites is required", help_text)
