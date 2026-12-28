"""Exercise review-delay with synthetic open-at-start counts through the CLI."""

import json
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest


def _counts(**changes):
    data = {
        "schema": "lure-review-window-counts-v1",
        "within": 1,
        "target_bps": 7500,
        "opening_overdue": 1,
        "opening_due": [1],
        "periods": [{"arrived": 1, "closed": 1}, {"arrived": 1, "closed": 1}],
    }
    data.update(changes)
    return json.dumps(data, separators=(",", ":")).encode()


def _run(tmp_path, raw, *flags, expected=0):
    path = tmp_path.resolve() / "PRIVATE_window.json"
    path.write_bytes(raw)
    result = subprocess.run(
        [sys.executable, "-B", "-m", "lurebench.cli", "review-delay", str(path), *flags],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == expected, result.stderr
    assert path.read_bytes() == raw
    for stream in (result.stdout, result.stderr):
        assert "PRIVATE_" not in stream
        assert str(path.parent) not in stream
        assert "Traceback" not in stream
        assert not re.search(r"[0-9a-fA-F]{64}", stream)
    if expected == 2:
        assert not result.stdout and result.stderr.strip()
        return
    assert not result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("pinned", [False, True])
def test_window_prints_only_the_same_aggregates_with_or_without_pin(tmp_path, pinned):
    raw = _counts() + b"\r\n"
    flags = ["--expected-sha256", sha256(raw).hexdigest()] if pinned else []
    assert _run(tmp_path, raw, *flags) == {
        "schema": "lure-review-window-delay-v1",
        "periods": 2,
        "within": 1,
        "target_bps": 7500,
        "opening": 2,
        "opening_overdue": 1,
        "arrived": 2,
        "closed": 2,
        "open": 2,
        "matured": 2,
        "not_yet_due": 1,
        "on_time": {"low": 0, "high": 2},
        "missed": {"low": 0, "high": 2},
        "opening_overdue_remaining": {"low": 0, "high": 1},
        "overdue_at_end": {"low": 1, "high": 2},
        "required_on_time": 2,
        "target_status": "indeterminate",
    }


def test_opening_only_with_no_deadlines_in_window_is_success(tmp_path):
    raw = _counts(within=2, opening_due=[0, 1], periods=[{"arrived": 0, "closed": 1}])
    report = _run(tmp_path, raw)
    assert report["target_status"] == "no_matured"
    assert report["required_on_time"] is None
    assert report["opening_overdue_remaining"] == report["overdue_at_end"] == {"low": 0, "high": 1}


def test_compact_maximum_periods_and_opening_buckets_parse_even_when_target_missed(tmp_path):
    # All close in the final period. Only the first new arrival is due then.
    periods = [{"arrived": 1, "closed": 0}] * 3659 + [{"arrived": 1, "closed": 7320}]
    raw = _counts(within=3659, opening_due=[1] * 3659, periods=periods)
    report = _run(tmp_path, raw, f"--expected-sha256={sha256(raw).hexdigest()}")
    assert report["periods"] == report["opening"] == report["arrived"] == 3660
    assert report["matured"] == 3660
    assert report["not_yet_due"] == 3659
    assert report["on_time"] == {"low": 1, "high": 1}
    assert report["target_status"] == "missed"


def test_window_pin_covers_exact_file_bytes(tmp_path):
    raw = _counts()
    _run(tmp_path, raw + b"\n", "--expected-sha256", sha256(raw).hexdigest(), expected=2)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"opening_due":[0],' + _counts()[1:],
        _counts(opening_due=[True]),
        _counts(opening_due=[]),
        _counts(opening_overdue=0, opening_due=[0]),
        _counts(periods=[{"arrived": 0, "closed": 3}, {"arrived": 1, "closed": 0}]),
        _counts(schema="lure-review-counts-v1"),
        _counts(cases=[{"id": "PRIVATE_case"}]),
    ],
)
def test_invalid_window_is_rejected_privately_even_with_matching_pin(tmp_path, raw):
    _run(tmp_path, raw, "--expected-sha256", sha256(raw).hexdigest(), expected=2)
