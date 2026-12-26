"""Run the synthetic audit example directly with no installed packages."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_audit_family_demo.py"


def invoke(*args):
    return subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *args],
        cwd=Path(__file__).resolve().parent, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=10,
    )


class TestAuditFamilyDemo(unittest.TestCase):
    def test_deterministic_aggregate_json(self):
        first = invoke()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stderr, "")
        self.assertEqual(first.stdout, invoke().stdout)
        demo = json.loads(first.stdout)
        self.assertEqual(demo["schema"], "lurebench-audit-family-demo-v1")
        self.assertIs(demo["synthetic"], True)
        self.assertEqual(demo["sites"], [
            {"population": 100, "sample": 100},
            {"population": 400, "sample": 390},
            {"population": 500, "sample": 10},
        ])
        self.assertEqual(demo["budget"], {
            "sites": 3, "confidence_bps": 9500, "site_confidence_bps": 9834,
            "coverage_floor_bps": 9502, "unused_alpha_bps": 2,
        })
        self.assertIn("Pooling is invalid", demo["warning"])

    def test_unequal_draws_and_one_unresolved(self):
        demo = json.loads(invoke().stdout)
        clear = demo["all_clear"]
        self.assertEqual(clear["invalid_pooled_upper_total"], 4)
        self.assertEqual(clear["site_upper_totals"], [0, 1, 166])
        self.assertEqual(clear["totals"], {
            "population": 1000, "sample": 500, "confirmed": 0, "unresolved": 0,
            "cleared": 500, "possible": 0, "upper_total": 167,
            "upper_fraction": {"numerator": 167, "denominator": 1000},
        })
        changed = demo["one_unresolved_at_last_site"]
        self.assertEqual(changed["site_upper_totals"], [0, 1, 234])
        self.assertEqual(changed["totals"], {
            "population": 1000, "sample": 500, "confirmed": 0, "unresolved": 1,
            "cleared": 499, "possible": 1, "upper_total": 235,
            "upper_fraction": {"numerator": 235, "denominator": 1000},
        })

    def test_rejects_arguments_without_echoing_them(self):
        for arg in ("input.json", "--site"):
            with self.subTest(arg=arg):
                result = invoke(arg)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, "usage: run_audit_family_demo.py\n")


if __name__ == "__main__":
    unittest.main()
