"""Offline review-delay CLI contracts using synthetic period counts only."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli, review_delay

PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _counts(*rows, within=1, target_bps=7500):
    data = {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": target_bps,
        "periods": [{"arrived": a, "closed": c} for a, c in rows],
    }
    return json.dumps(data).encode()


EXAMPLE = _counts((2, 0), (2, 1), (0, 2))
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def counts(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_counts.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *argv, expected=0):
    try:
        status = cli.main([str(arg) for arg in argv])
    except SystemExit as exc:  # argparse may exit on invalid arguments
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    for stream in (out, err):
        assert "PRIVATE_" not in stream
        assert "Traceback" not in stream
        assert not re.search(r"[a-fA-F0-9]{64}", stream)
    if expected == 2:
        assert not out and err.strip()
        return err
    assert not err
    return json.loads(out)


@pytest.mark.parametrize("pin", [[], [PIN, DIGEST], [f"{PIN}={DIGEST}"]])
def test_indeterminate_is_success_and_only_aggregates_are_printed(counts, capsys, pin):
    assert _run(capsys, "review-delay", counts, *pin) == {
        "schema": "lure-review-delay-v1",
        "periods": 3,
        "within": 1,
        "target_bps": 7500,
        "arrived": 4,
        "closed": 3,
        "open": 1,
        "matured": 4,
        "not_yet_due": 0,
        "on_time": {"low": 1, "high": 3},
        "missed": {"low": 1, "high": 3},
        "required_on_time": 3,
        "target_status": "indeterminate",
    }
    assert counts.read_bytes() == EXAMPLE


def test_missed_is_success_and_recent_closures_do_not_count(counts, capsys):
    counts.write_bytes(_counts((3, 1), (0, 0), (2, 2)))
    assert _run(capsys, "review-delay", counts) == {
        "schema": "lure-review-delay-v1",
        "periods": 3,
        "within": 1,
        "target_bps": 7500,
        "arrived": 5,
        "closed": 3,
        "open": 2,
        "matured": 3,
        "not_yet_due": 2,
        "on_time": {"low": 1, "high": 1},
        "missed": {"low": 2, "high": 2},
        "required_on_time": 3,
        "target_status": "missed",
    }


def test_no_matured_is_success_with_null_requirement(counts, capsys):
    counts.write_bytes(_counts((2, 2)))
    report = _run(capsys, "review-delay", counts)
    assert report["target_status"] == "no_matured"
    assert report["required_on_time"] is None
    assert report["on_time"] == report["missed"] == {"low": 0, "high": 0}


def test_period_count_and_file_size_limits_are_inclusive(counts, capsys):
    rows = [(10**9, 0)] + [(0, 0)] * 3658 + [(0, 10**9)]
    raw = _counts(*rows, within=3659, target_bps=10000).ljust(LIMIT)
    counts.write_bytes(raw)
    report = _run(capsys, "review-delay", counts, PIN, sha256(raw).hexdigest())
    assert report["periods"] == 3660
    assert report["target_status"] == "met"
    assert report["on_time"] == {"low": 10**9, "high": 10**9}
    counts.write_bytes(raw + b" ")
    _run(capsys, "review-delay", counts, expected=2)
    counts.write_bytes(_counts(*rows, (0, 0)))
    _run(capsys, "review-delay", counts, expected=2)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"PRIVATE_invalid\xff",
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b" {}",
        b'{"within": 0, ' + EXAMPLE[1:],
        EXAMPLE.replace(b'"closed": 1', b'"closed": 0, "closed": 1'),
        EXAMPLE.replace(b'"closed": 1', b'"closed": NaN'),
        EXAMPLE.replace(b'"closed": 1', b'"closed": 1e999'),
        EXAMPLE.replace(b"counts-v1", b"counts-v2"),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        EXAMPLE.replace(b'"closed": 1', b'"closed": 1, "id": "PRIVATE_case"'),
        _counts((1, True)),
        _counts((1.0, 0)),
        _counts((1, 0), within=3660),
        _counts((1, 0), target_bps=0),
        _counts((0, 1), (1, 0)),
        _counts((0, 0)),
        _counts((10**9, 0), (1, 0)),
    ],
)
def test_strict_input_even_with_matching_pin(counts, capsys, raw):
    counts.write_bytes(raw)
    _run(capsys, "review-delay", counts, PIN, sha256(raw).hexdigest(), expected=2)


def test_pin_covers_exact_bytes_and_never_appears_in_errors(counts, capsys):
    counts.write_bytes(EXAMPLE + b"\n")
    for pin in (DIGEST, "PRIVATE_pin", ""):
        _run(capsys, "review-delay", counts, PIN, pin, expected=2)


def test_argument_errors_do_not_echo_options_paths_or_pins(counts, capsys):
    cmd = ["review-delay", counts]
    for argv in (
        ["review-delay", PIN, DIGEST],
        [*cmd, PIN],
        [*cmd, PIN, DIGEST, "PRIVATE_extra.json"],
        [*cmd, "--PRIVATE_unknown", counts],
        ["--PRIVATE_unknown=PRIVATE_value", *cmd],
        [*cmd, "--expected-sha", DIGEST],
        [*cmd, PIN, DIGEST, PIN, DIGEST],
        [*cmd, f"{PIN}=PRIVATE_first", PIN, DIGEST],
    ):
        err = _run(capsys, *argv, expected=2)
        assert str(counts.parent) not in err
        # Static argparse usage may list the supported flag; the error must not echo it.
        assert "--expected-sha" not in err.strip().splitlines()[-1]


def test_missing_file_directory_and_symlinks_fail_closed(counts, capsys):
    base = counts.parent
    link = base / "PRIVATE_link.json"
    link.symlink_to(counts)
    alias = base / "PRIVATE_alias"
    nested = base / "PRIVATE_source" / "nested"
    nested.mkdir(parents=True)
    alias.symlink_to(nested.parent, target_is_directory=True)
    (nested / counts.name).write_bytes(EXAMPLE)
    for path in (base / "PRIVATE_missing.json", nested, link, alias / nested.name / counts.name):
        _run(capsys, "review-delay", path, expected=2)


@pytest.mark.parametrize("pin", [[], [PIN, DIGEST]])
def test_rechecks_exact_bytes_after_analysis_before_printing(counts, capsys, monkeypatch, pin):
    analyze = review_delay.review_delay
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # same length and parsed counts

    def change_source(data):
        result = analyze(data)
        counts.write_bytes(changed)
        return result

    monkeypatch.setattr(review_delay, "review_delay", change_source)
    _run(capsys, "review-delay", counts, *pin, expected=2)
    assert counts.read_bytes() == changed
