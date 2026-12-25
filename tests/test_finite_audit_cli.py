"""Offline CLI contracts using only synthetic population counts."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from lurebench import cli

BOUND = [
    "audit-bound", "--population", "10", "--sample", "5", "--confirmed", "1", "--unresolved", "2",
]
SIZE = ["audit-size", "--population", "20", "--max-total", "0"]
MARGIN = ["audit-margin", *BOUND[1:], "--max-total", "8"]


class TestFiniteAuditCLI(unittest.TestCase):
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

    def test_bound_counts_unresolved_and_includes_sample(self):
        # At K=7 the chance of at most three events in five draws is exactly 1/2.
        for flags, confidence, upper in [([], 9500, 8), (["--confidence-bps=5000"], 5000, 6)]:
            with self.subTest(confidence=confidence):
                self.assertEqual(json.loads(self._run([*BOUND, *flags])), {
                    "schema": "lurebench-finite-audit-v1",
                    "population": 10,
                    "sample": 5,
                    "confirmed": 1,
                    "unresolved": 2,
                    "cleared": 2,
                    "possible": 3,
                    "confidence_bps": confidence,
                    "upper_total": upper,
                    "upper_fraction": {"numerator": upper, "denominator": 10},
                })

    def test_clean_sample_excludes_equality_at_cutoff(self):
        # With one event in 20, the chance of missing it in 19 draws is exactly 5%.
        for flags, confidence, size in [([], 9500, 19), (["--confidence-bps", "5000"], 5000, 10)]:
            with self.subTest(confidence=confidence):
                self.assertEqual(json.loads(self._run([*SIZE, *flags])), {
                    "schema": "lurebench-finite-audit-size-v1",
                    "population": 20,
                    "max_total": 0,
                    "confidence_bps": confidence,
                    "minimum_clean_sample": size,
                })
                for sample, upper in [(size, 0), (size - 1, 1)]:
                    report = self._run([
                        "audit-bound", "--population", "20", "--sample", str(sample),
                        "--confirmed", "0", "--unresolved", "0", *flags,
                    ])
                    self.assertEqual(json.loads(report)["upper_total"], upper)

    def test_margin_exposes_first_excess_without_changing_original_bound(self):
        result = json.loads(self._run(MARGIN))
        self.assertEqual(result["bound"], json.loads(self._run(BOUND)))
        self.assertEqual(result["margin"], {
            "max_total": 8, "last_within": 0, "first_exceeding": 1,
            "upper_at_first_exceeding": 9,
        })
        self._run([*MARGIN[:-1], "11"], 2)
        self._run([*BOUND, "--max-total", "8"], 2)

    def test_positive_caps_including_population(self):
        for cap, size in [(1, 16), (20, 1)]:
            with self.subTest(cap=cap):
                report = json.loads(self._run([*SIZE[:-1], str(cap)]))
                self.assertEqual(report["max_total"], cap)
                self.assertEqual(report["minimum_clean_sample"], size)

    def test_invalid_counts_and_confidence(self):
        for base, flag, value in [
            (BOUND, "--population", "0"), (SIZE, "--population", "10001"),
            (BOUND, "--sample", "0"), (BOUND, "--sample", "11"),
            (BOUND, "--confirmed", "-1"), (BOUND, "--unresolved", "-1"),
            (BOUND, "--unresolved", "5"), (SIZE, "--max-total", "-1"),
            (SIZE, "--max-total", "21"), (BOUND, "--confidence-bps", "0"),
            (SIZE, "--confidence-bps", "10000"),
        ]:
            with self.subTest(flag=flag, value=value):
                argv = [*base, "--confidence-bps", "9500"]
                argv[argv.index(flag) + 1] = value
                self._run(argv, 2)

    def test_required_exact_single_integer_flags(self):
        for base in (BOUND, SIZE, MARGIN):
            argv = [*base, "--confidence-bps", "9500"]
            for i in range(1, len(argv), 2):
                flag, value = argv[i:i + 2]
                with self.subTest(command=base[0], flag=flag):
                    if flag != "--confidence-bps":
                        self._run([*argv[:i], *argv[i + 2:]], 2)
                    self._run([*argv[:i], flag[:-1], *argv[i + 1:]], 2)
                    self._run([*argv, f"{flag}={value}"], 2)
                    self._run([*argv[:i], flag, "1.5", *argv[i + 2:]], 2)

    def test_help_explains_sampling_scope(self):
        for command in ("audit-bound", "audit-size", "audit-margin"):
            help_text = " ".join(self._run([command, "--help"]).split())
            self.assertIn("simple random sample without replacement", help_text)
            self.assertIn("total includes the sample", help_text)
            self.assertIn("No claim about future mail or recall", help_text)
