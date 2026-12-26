"""Exercise discovery in a fresh, standard-library-only interpreter."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = """
import os
import sys

sys.path.insert(0, os.getcwd())
# Python 3.11's copy module probes org.python.core for Jython.
allowed = sys.stdlib_module_names | {"lurebench", "org"}
blocked = {"os.system", "os.mkdir", "os.link", "os.symlink", "os.rename", "os.remove"}

def guard(event, args):
    if event == "import" and args[0].partition(".")[0] not in allowed:
        raise SystemExit("unexpected optional import")
    if event == "open":
        path, _, flags = args
        if (flags & (os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_RDWR)
                or not str(path).endswith((".py", ".pyc"))):
            raise SystemExit("unexpected file access")
    if event in blocked or event.startswith((
        "socket.", "subprocess.", "os.exec", "os.spawn", "os.posix_spawn",
    )):
        raise SystemExit("unexpected external work")

sys.addaudithook(guard)
from lurebench.cli import main
raise SystemExit(main())
"""


class TestCommandGuideOffline(unittest.TestCase):
    def invoke(self, *args, status=0):
        result = subprocess.run(
            [sys.executable, "-B", "-I", "-S", "-c", PROBE, *args],
            cwd=ROOT, env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        if status == 2:
            self.assertTrue(result.stderr.strip())
            self.assertNotIn(str(ROOT), result.stdout + result.stderr)
        else:
            self.assertEqual(result.stderr, "")
        self.assertNotIn("Traceback", result.stderr)
        return result

    def test_help_and_listing(self):
        self.assertIn("commands --find", self.invoke("--help").stdout)
        self.assertIn("--find", self.invoke("commands", "--help").stdout)
        self.assertIn("referral-shift", self.invoke("commands").stdout)
        guide = json.loads(self.invoke("commands", "--json").stdout)
        self.assertIn("commands", {row["name"] for row in guide["commands"]})

    def test_search_does_not_publish_or_serve(self):
        matches = self.invoke("commands", "--find", "PuBLiSh").stdout
        self.assertIn("publish", matches.split())
        self.assertNotIn("PuBLiSh", matches)
        guide = json.loads(self.invoke("commands", "--find", "serve", "--json").stdout)
        self.assertIn("permit-serve", {row["name"] for row in guide["commands"]})

    def test_private_queries_never_echo(self):
        marker = "privatecanary972"
        for args in (
            ["--find", f"/private/{marker}.json"],
            ["--find", f"{marker}@example.test", "--json"],
            ["--find", f"--{marker}"],
            ["--find", marker, "--find", "offline"],
            ["--fin", marker],
        ):
            with self.subTest(args=args):
                result = self.invoke("commands", *args, status=2)
                self.assertNotIn(marker, result.stdout + result.stderr)
        missing = self.invoke("commands", "--find", marker, "--json", status=1)
        self.assertNotIn(marker, missing.stdout + missing.stderr)
        self.assertEqual(json.loads(missing.stdout)["commands"], [])
