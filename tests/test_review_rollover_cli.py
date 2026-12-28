"""Offline CLI contracts for synthetic pairs of adjacent review counts."""

import json
import re
from hashlib import sha256
from unittest.mock import Mock

import pytest

from lurebench import cli, review_rollover

PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _counts(*rows, within=1, target=10000, due=None, overdue=0):
    data = {
        "schema": "lure-review-counts-v1",
        "within": within,
        "target_bps": target,
        "periods": [{"arrived": a, "closed": c} for a, c in rows],
    }
    if due is not None:
        data.update(schema="lure-review-window-counts-v1", opening_due=due, opening_overdue=overdue)
    return data


def _pair(left, right):
    return json.dumps(
        {"schema": "lure-review-rollover-counts-v1", "left": left, "right": right}
    ).encode()


EXAMPLE = _pair(_counts((2, 1)), _counts((0, 1), due=[1])) + b"\r\n"
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def counts(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_pair.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, path, *flags, expected=0):
    try:
        status = cli.main(["review-rollover", str(path), *flags])
    except SystemExit as exc:  # argparse rejects invalid arguments before dispatch
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    for stream in (out, err):
        assert "PRIVATE_" not in stream and str(path.parent) not in stream
        assert "Traceback" not in stream
        assert not re.search(r"[a-fA-F0-9]{64}", stream)
    if expected == 2:
        assert not out and err.strip()
        return
    assert not err
    return json.loads(out)


@pytest.mark.parametrize("flags", [(), (PIN, DIGEST), (f"{PIN}={DIGEST}",)])
def test_early_closure_counts_toward_right_deadline_without_echoing_pin(counts, capsys, flags):
    assert _run(capsys, counts, *flags) == {
        "schema": "lure-review-rollover-v1",
        "left_periods": 1,
        "right_periods": 1,
        "within": 1,
        "target_bps": 10000,
        "opening": 0,
        "arrived": 2,
        "closed": 2,
        "open": 0,
        "carried": 1,
        "carried_overdue": 0,
        "closed_ahead": 1,
        "matured": 2,
        "on_time": {"low": 2, "high": 2},
        "missed": {"low": 0, "high": 0},
        "required_on_time": 2,
        "target_status": "met",
        "overdue_at_end": {"low": 0, "high": 0},
    }
    assert counts.read_bytes() == EXAMPLE


def test_inherited_overdue_and_uncertain_closures_are_success(counts, capsys):
    left = _counts((1, 0), due=[0], overdue=1, target=7500)
    right = _counts((1, 1), (1, 1), due=[1], overdue=1, target=7500)
    counts.write_bytes(_pair(left, right))
    report = _run(capsys, counts)
    assert report["opening"] == report["carried_overdue"] == 1
    assert report["carried"] == report["matured"] == report["required_on_time"] == 2
    assert report["on_time"] == report["missed"] == {"low": 0, "high": 2}
    assert report["overdue_at_end"] == {"low": 1, "high": 2}
    assert report["target_status"] == "indeterminate"


def test_no_deadlines_in_either_window_is_success(counts, capsys):
    counts.write_bytes(_pair(_counts((1, 1), within=2), _counts((1, 0), within=2)))
    report = _run(capsys, counts)
    assert report["closed_ahead"] == report["matured"] == 0
    assert report["required_on_time"] is None
    assert report["target_status"] == "no_matured"


def test_maximum_windows_fit_at_exact_byte_limit_even_when_target_missed(counts, capsys):
    # All opening buckets and one new arrival survive the first period.
    left = _counts((1, 0), within=3659, due=[1] * 3659)
    right = _counts(*([(0, 0)] * 3659), within=3659, due=[1] * 3659, overdue=1)
    raw = _pair(left, right).ljust(LIMIT)
    counts.write_bytes(raw)
    report = _run(capsys, counts, PIN, sha256(raw).hexdigest())
    assert report["carried"] == report["matured"] == 3660
    assert report["missed"] == {"low": 3660, "high": 3660}
    assert report["target_status"] == "missed"
    counts.write_bytes(raw + b" ")
    _run(capsys, counts, expected=2)


def test_json_node_limit_applies_before_schema_validation(counts, capsys, monkeypatch):
    # The largest legal pair is covered above. An oversized array must fail
    # during JSON preflight, not just because it is not a counts object.
    raw = json.dumps([0] * 30_000).encode()  # 30,001 nodes including the array
    assert len(raw) < LIMIT
    counts.write_bytes(raw)
    analyze = Mock()
    monkeypatch.setattr(review_rollover, "review_rollover", analyze)
    _run(capsys, counts, expected=2)
    analyze.assert_not_called()


@pytest.mark.parametrize(
    "raw",
    [
        b"PRIVATE_invalid\xff",
        EXAMPLE + b"{}",
        EXAMPLE.replace(b"rollover-counts-v1", b"rollover-counts-v2"),
        EXAMPLE.replace(b'"right":', b'"right": {}, "right":'),
        EXAMPLE.replace(b'"opening_due":', b'"opening_due": [0], "opening_due":'),
        EXAMPLE.replace(b'"opening_overdue": 0', b'"opening_overdue": false'),
        EXAMPLE.replace(b'"closed": 1', b'"closed": NaN', 1),
        EXAMPLE.replace(b'"arrived": 2', b'"arrived": 2, "id": "PRIVATE_case"'),
        _pair(_counts((2, 1)), _counts((0, 1), due=[1], target=7500)),
        # Both sides valid, same carry total, but no left arrival could already be overdue.
        _pair(_counts((2, 1)), _counts((0, 1), due=[0], overdue=1)),
    ],
)
def test_invalid_pairs_fail_privately_despite_matching_pin(counts, capsys, raw):
    counts.write_bytes(raw)
    _run(capsys, counts, PIN, sha256(raw).hexdigest(), expected=2)


def test_pin_covers_exact_pair_bytes(counts, capsys):
    counts.write_bytes(EXAMPLE.rstrip())
    _run(capsys, counts, PIN, DIGEST, expected=2)


@pytest.mark.parametrize(
    "flags",
    [
        (PIN, "PRIVATE_pin"),
        (PIN, DIGEST.upper()),
        (PIN, DIGEST, f"{PIN}={DIGEST}"),
        ("--expected-sha", DIGEST),
        ("--PRIVATE_unknown", DIGEST),
        (PIN, DIGEST, "PRIVATE_extra.json"),
    ],
)
def test_bad_options_never_echo_paths_arguments_or_pins(counts, capsys, flags):
    _run(capsys, counts, *flags, expected=2)


def test_missing_file_and_symlinks_are_private_errors(counts, capsys):
    link = counts.with_name("PRIVATE_link.json")
    link.symlink_to(counts)
    alias = counts.with_name("PRIVATE_alias")
    alias.symlink_to(counts.parent, target_is_directory=True)
    for path in (counts.with_name("PRIVATE_missing"), link, alias / counts.name):
        _run(capsys, path, expected=2)


@pytest.mark.parametrize("flags", [(), (PIN, DIGEST)])
def test_rechecks_exact_bytes_before_printing(counts, capsys, monkeypatch, flags):
    analyze = review_rollover.review_rollover
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # same length, identical parsed counts

    def change_source(data):
        result = analyze(data)
        counts.write_bytes(changed)
        return result

    monkeypatch.setattr(review_rollover, "review_rollover", change_source)
    _run(capsys, counts, *flags, expected=2)
    assert counts.read_bytes() == changed
