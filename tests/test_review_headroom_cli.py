"""Offline review-headroom CLI contracts using synthetic capacity scenarios."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli

CMD = "review-headroom"
PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _scenario(*rows, within=1):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }
    return json.dumps(data).encode() + b"\r\n"


EXAMPLE = _scenario((2, 2, 0), (2, 2, 0), (0, 1, 2))
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def scenario(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_scenario.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *argv, expected=0):
    try:
        status = cli.main([str(arg) for arg in argv])
    except SystemExit as exc:  # argparse errors
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    assert "PRIVATE_" not in out + err
    assert "Traceback" not in err
    assert not re.search(r"[a-fA-F0-9]{64}", err)
    if expected == 2:
        assert not out and err.strip()
        return
    assert not err
    assert len(out.encode()) <= LIMIT
    report = json.loads(out)
    assert out.removesuffix("\n") == json.dumps(report, separators=(",", ":"), allow_nan=False)
    assert report["feasible"] is (expected == 0)
    return report


@pytest.mark.parametrize("flags", [[], [PIN, DIGEST], [f"{PIN}={DIGEST}"]])
def test_exact_report_includes_later_binding_deadline_and_byte_digest(scenario, capsys, flags):
    assert _run(capsys, CMD, scenario, *flags) == {
        "schema": "lure-review-headroom-v1",
        "scenario_sha256": DIGEST,
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "feasible": True,
        "minimum_added": 0,
        "bottleneck": None,
        "committed": {
            "extra_by_period": [1, 1],
            "binding_deadline": [2, 2],
            "guaranteed_extra": 1,
            "weakest_periods": [0, 1],
        },
        "surge": {
            "extra_by_period": [2, 3],
            "binding_deadline": [1, 2],
            "guaranteed_extra": 2,
            "weakest_periods": [0],
        },
    }
    assert scenario.read_bytes() == EXAMPLE


def test_zero_guarantee_keeps_original_closures_until_detection(scenario, capsys):
    # The plan waits until 1 to close both initial cases. A burst at 1 cannot
    # reclaim standby at 0 or count the added slot at 2 twice.
    scenario.write_bytes(_scenario((2, 0, 2), (1, 2, 0), (0, 0, 1)))
    report = _run(capsys, CMD, scenario)
    assert report["minimum_added"] == 1
    assert report["committed"] == {
        "extra_by_period": [0, 0], "binding_deadline": [1, 2],
        "guaranteed_extra": 0, "weakest_periods": [0, 1],
    }
    assert report["surge"] == {
        "extra_by_period": [2, 0], "binding_deadline": [1, 2],
        "guaranteed_extra": 0, "weakest_periods": [1],
    }


def test_exit_one_preserves_original_bottleneck_without_modes(scenario, capsys):
    raw = _scenario((0, 3, 0), (3, 1, 0), (0, 0, 1))
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    assert _run(capsys, CMD, scenario, PIN, digest, expected=1) == {
        "schema": "lure-review-headroom-v1",
        "scenario_sha256": digest,
        "periods": 3,
        "within": 1,
        "arrived": 3,
        "feasible": False,
        "minimum_added": None,
        "bottleneck": {"start": 1, "end": 2, "required": 3, "available": 2, "shortfall": 1},
        "committed": None,
        "surge": None,
    }


@pytest.mark.parametrize("within", [0, 3659])
def test_full_horizon_keeps_all_ties_and_unclipped_counts(scenario, capsys, within):
    rows = [(1, 10**9, 10**9)] * (3660 - within) + [(0, 10**9, 10**9)] * within
    raw = _scenario(*rows, within=within).ljust(LIMIT)
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    report = _run(capsys, CMD, scenario, PIN, digest)
    assert report["scenario_sha256"] == digest
    assert report["periods"] == 3660
    assert report["arrived"] == 3660 - within
    for mode, slots in (("committed", 10**9), ("surge", 2 * 10**9)):
        allowance = slots * (within + 1) - 1
        assert report[mode] == {
            "extra_by_period": [allowance] * (3660 - within),
            "binding_deadline": list(range(within, 3660)),
            "guaranteed_extra": allowance,
            "weakest_periods": list(range(3660 - within)),
        }


def test_invalid_arguments_are_private_and_never_write_a_report(scenario, capsys):
    output = scenario.parent / "PRIVATE_report.json"
    for argv in (
        [PIN, DIGEST, CMD, scenario],
        [CMD, PIN, DIGEST],
        [CMD, scenario, PIN],
        [CMD, scenario, PIN, ""],
        [CMD, scenario, PIN, DIGEST.upper()],
        [CMD, scenario, PIN, "PRIVATE_bad_pin"],
        [CMD, scenario, "--expected-sha", DIGEST],
        [CMD, scenario, PIN, DIGEST, f"{PIN}={DIGEST}"],
        [CMD, scenario, f"{PIN}=PRIVATE_first", PIN, DIGEST],
        [CMD, scenario, PIN, DIGEST, "--help"],
        [CMD, scenario, "--PRIVATE_unknown=PRIVATE_value"],
        [CMD, scenario, PIN, DIGEST, output],
        [CMD, scenario, "--out", output],
    ):
        _run(capsys, *argv, expected=2)
    assert not output.exists()
    assert scenario.read_bytes() == EXAMPLE


def test_pin_rejects_line_ending_change(scenario, capsys):
    scenario.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    _run(capsys, CMD, scenario, PIN, DIGEST, expected=2)


@pytest.mark.parametrize("flags", [[], [PIN, DIGEST]])
def test_rechecks_bytes_after_analysis_before_printing(scenario, capsys, monkeypatch, flags):
    from lurebench import review_headroom

    analyze = review_headroom.review_headroom
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # Same length and parsed scenario.

    def change_source(data):
        report = analyze(data)
        scenario.write_bytes(changed)
        return report

    monkeypatch.setattr(review_headroom, "review_headroom", change_source)
    _run(capsys, CMD, scenario, *flags, expected=2)
    assert scenario.read_bytes() == changed


def test_invalid_scenarios_are_private_even_with_matching_pin(scenario, capsys):
    for raw in (
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b" {}",
        EXAMPLE.replace(b'"base": 2', b'"base": 0, "base": 2', 1),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        _scenario((1, True, 0), within=0),
        _scenario((1, 0, 0)),  # Missing deadline period, not a valid overload.
        _scenario(*[(1, 1, 0)] * 3661, within=0),
        EXAMPLE.ljust(LIMIT + 1),
    ):
        scenario.write_bytes(raw)
        _run(capsys, CMD, scenario, PIN, sha256(raw).hexdigest(), expected=2)


def test_missing_and_linked_sources_fail_privately(scenario, capsys):
    link = scenario.parent / "PRIVATE_link"
    _run(capsys, CMD, link, expected=2)
    link.symlink_to(scenario)
    _run(capsys, CMD, link, PIN, DIGEST, expected=2)
    source = scenario.parent / "PRIVATE_source"
    source.mkdir()
    (source / scenario.name).write_bytes(EXAMPLE)
    alias = scenario.parent / "PRIVATE_alias"
    alias.symlink_to(source, target_is_directory=True)
    _run(capsys, CMD, alias / scenario.name, PIN, DIGEST, expected=2)
