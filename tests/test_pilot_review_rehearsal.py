"""The published one-command exercise needs only Python and the checkout."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

# Install the guard before importing the CLI. Count caught attempts too:
# swallowing an unavailable provider exception must not turn into success.
_GUARDED_START = """
import sys
events = []
def guard(event, args):
    if event.startswith(("socket.", "urllib.Request", "http.client.")):
        events.append(event)
        raise RuntimeError("unexpected network activity")
sys.addaudithook(guard)
import runpy
try:
    runpy.run_module("scripts.run_pilot_review_demo", run_name="__main__")
finally:
    if events:
        raise RuntimeError("review rehearsal tried to use the network")
"""


@pytest.mark.skipif(os.name != "posix", reason="review requires private POSIX storage")
def test_no_site_private_review_demo(tmp_path):
    root = tmp_path.resolve()
    command = [sys.executable, "-B", "-E", "-S", "-c", _GUARDED_START]

    def run(*extra):
        return subprocess.run([*command, *extra], cwd=Path(__file__).resolve().parents[1],
                              env={**os.environ, "TMPDIR": str(root)}, timeout=30,
                              capture_output=True)

    result = run()
    assert result.returncode == 0 and not result.stderr
    assert json.loads(result.stdout) == {
        "matched_register": 1, "omitted_failure": "rejected", "relocated_replays": 2,
        "returns_at_intake": 2, "slots": 3, "synthetic": True,
    }
    rejected = run("PRIVATE.json")
    assert rejected.returncode == 2 and not rejected.stdout
    assert rejected.stderr and b"PRIVATE" not in rejected.stderr
    assert list(root.iterdir()) == []
