"""Check the isolated allocation demo against direct hypergeometric counts."""

import json
import subprocess
import sys
import unittest
from math import comb
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_audit_allocation_demo.py"


def invoke(*args):
    return subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *args],
        cwd=Path(__file__).resolve().parent, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=10,
    )


def upper(n, sample, reserve):
    # At 9834 bps the first rejected population total has tail <= 166/10000.
    for k in range(reserve + 1, n + 1):
        ways = sum(comb(k, i) * comb(n - k, sample - i) for i in range(reserve + 1))
        if 10000 * ways <= 166 * comb(n, sample):
            return k - 1
    return n


class TestAuditAllocationDemo(unittest.TestCase):
    def test_deterministic_pre_draw_example(self):
        first = invoke()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout, invoke().stdout)
        demo = json.loads(first.stdout)
        self.assertEqual(demo["schema"], "lurebench-audit-allocation-demo-v1")
        self.assertIs(demo["synthetic"], True)
        self.assertEqual(demo["max_total"], 100)
        self.assertEqual(demo["budget"]["confidence_bps"], 9500)
        self.assertEqual(demo["budget"]["site_confidence_bps"], 9834)
        self.assertEqual(demo["offices"], [
            {"population": 100, "capacity": 100, "reserve": 1},
            {"population": 150, "capacity": 100, "reserve": 1},
            {"population": 1000, "capacity": 150, "reserve": 3},
        ])
        self.assertIn("before any draws", demo["assumptions"])
        self.assertIn("no outcome is guaranteed", demo["assumptions"])

    def test_reserves_and_equal_sample_cost(self):
        demo = json.loads(invoke().stdout)
        sites = demo["offices"]
        for key, samples, cost in [
            ("fixed_reserve", [26, 40, 134], 200),
            ("zero_reserve", [16, 26, 62], 104),
        ]:
            plan = demo[key]
            self.assertEqual(plan["samples"], samples)
            self.assertEqual(plan["minimum_reviews"], cost)
            bounds = [upper(s["population"], n, 0 if key == "zero_reserve" else s["reserve"])
                      for s, n in zip(sites, samples, strict=True)]
            self.assertEqual(plan["site_upper_totals"], bounds)
            self.assertEqual(plan["projected_upper_total"], sum(bounds))
            self.assertEqual(sum(bounds), demo["max_total"])

        baseline = demo["equal_sample_baseline"]
        count = baseline["sample_per_office"]
        self.assertEqual(count, 95)
        self.assertTrue(all(s["reserve"] <= count <= s["capacity"] for s in sites))
        limits = [upper(s["population"], count, s["reserve"]) for s in sites]
        self.assertEqual(baseline["site_upper_totals"], limits)
        self.assertEqual(baseline["projected_upper_total"], sum(limits))
        self.assertEqual(sum(limits), demo["max_total"])
        self.assertEqual(sum(upper(s["population"], count - 1, s["reserve"]) for s in sites), 101)
        self.assertEqual(baseline["reviews"], 285)
        self.assertEqual(demo["reviews_saved_vs_equal"], 85)

    def test_reduced_staffing_misses_target_even_at_capacity(self):
        demo = json.loads(invoke().stdout)
        short = demo["reduced_staffing"]
        self.assertIs(short["feasible"], False)
        self.assertEqual(short["capacities"], [100, 100, 90])
        total = sum(upper(s["population"], n, s["reserve"])
                    for s, n in zip(demo["offices"], short["capacities"], strict=True))
        self.assertEqual(total, 103)
        self.assertEqual(short["capacity_upper_total"], total)
        self.assertGreater(total, demo["max_total"])

    def test_rejects_arguments_without_echoing_them(self):
        result = invoke("input.json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "usage: run_audit_allocation_demo.py\n")


if __name__ == "__main__":
    unittest.main()
