"""Offline CLI contracts for pre-draw referral shift planning."""

import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from lurebench import cli

ADDED = ["--added", "5", "4", "1"]
REMOVED = ["--removed", "3", "3", "0"]
TARGET = ["--max-width", "4"]
EXAMPLE = [*ADDED, *REMOVED, *TARGET]


class TestShiftPlanCLI(unittest.TestCase):
    def _run(self, flags, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                status = cli.main(["plan-referral-shift", *flags])
            except SystemExit as exc:  # argparse errors
                status = exc.code
        self.assertEqual(status, expected, flags)
        if expected == 2:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue().strip())
            self.assertNotIn("Traceback", err.getvalue())
            self.assertNotIn("private-token", err.getvalue())
            self.assertNotIn("1234567", err.getvalue())
            return
        self.assertEqual(err.getvalue(), "")
        report = json.loads(out.getvalue())
        self.assertIs(report["feasible"], expected == 0)
        return report

    def test_default_confidence_and_minimum_sample_tie(self):
        # The first added review can be unresolved. Five reviews suffice;
        # (2, 3) wins over (3, 2) and (4, 1) at the same full width.
        self.assertEqual(self._run(EXAMPLE), {
            "schema": "lurebench-referral-shift-plan-v1",
            "confidence_bps": 9500, "tail_confidence_bps": 9875,
            "max_width": 4, "feasible": True, "total_sample": 5, "worst_width": 4,
            "added": {"population": 5, "capacity": 4, "reserve": 1,
                      "sample": 2, "worst_width": 4},
            "removed": {"population": 3, "capacity": 3, "reserve": 0,
                        "sample": 3, "worst_width": 0},
        })

    def test_unattainable_returns_cheapest_narrowest_plan(self):
        # Reserve exceeds capacity: no added sample can improve the width.
        flags = [*REMOVED, "--added", "5", "2", "3", "--max-width=4", "--confidence-bps=9501"]
        self.assertEqual(self._run(flags, 1), {
            "schema": "lurebench-referral-shift-plan-v1",
            "confidence_bps": 9501, "tail_confidence_bps": 9876,
            "max_width": 4, "feasible": False, "total_sample": 3, "worst_width": 5,
            "added": {"population": 5, "capacity": 2, "reserve": 3,
                      "sample": 0, "worst_width": 5},
            "removed": {"population": 3, "capacity": 3, "reserve": 0,
                        "sample": 3, "worst_width": 0},
        })

    def test_no_changes_at_last_usable_confidence(self):
        plan = self._run(["--added", "0", "0", "0", "--removed", "0", "0", "0",
                          "--max-width", "0", "--confidence-bps", "9996"])
        self.assertEqual(plan["tail_confidence_bps"], 9999)
        self.assertEqual(plan["total_sample"], 0)
        self.assertEqual(plan["worst_width"], 0)

    def test_exact_single_flags(self):
        confidence = ["--confidence-bps", "9500"]
        args = [*EXAMPLE, *confidence]
        for group in (ADDED, REMOVED, TARGET, confidence):
            flag = group[0]
            start = args.index(flag)
            with self.subTest(flag=flag):
                if group != confidence:
                    self._run([*args[:start], *args[start + len(group):]], 2)
                self._run([*args[:start], flag[:-1], *args[start + 1:]], 2)
                repeat = group if len(group) == 4 else [f"{flag}={group[1]}"]
                self._run([*args, *repeat], 2)

    def test_invalid_counts_and_private_arguments(self):
        for flags in [
            [*ADDED[:-1], *REMOVED, *TARGET],
            ["--added", "1001", "1", "0", *REMOVED, *TARGET],
            ["--added", "2", "3", "0", *REMOVED, *TARGET],
            [*ADDED, "--removed", "2", "1", "3", *TARGET],
            [*ADDED, "--removed", "2", "1.5", "0", *TARGET],
            [*ADDED, *REMOVED, "--max-width", "-1"],
            [*ADDED, *REMOVED, "--max-width", "2001"],
            [*EXAMPLE, "--confidence-bps", "0"],
            [*EXAMPLE, "--confidence-bps", "9997"],
            [*EXAMPLE, "--confidence-bps", "1234567"],
            [*EXAMPLE, "--confidence-bps", "True"],
            [*ADDED, *REMOVED, "--max-width", "private-token"],
            [*EXAMPLE, "--private-token"],
            [*EXAMPLE, "private-token"],
        ]:
            with self.subTest(flags=flags):
                self._run(flags, 2)
