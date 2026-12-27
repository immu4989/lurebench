"""Offline stress-review CLI contracts with synthetic capacity counts."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli

PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _scenario(*rows, within=1):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }
    return json.dumps(data).encode() + b"\r\n"


EXAMPLE = _scenario((2, 2, 0), (2, 2, 0), (0, 0, 2))
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def scenario(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_scenario.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *args, expected=0):
    try:
        status = cli.main(["stress-review", *map(str, args)])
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
def test_zero_tolerance_is_success_with_exact_scenario_digest(scenario, capsys, flags):
    assert _run(capsys, scenario, *flags) == {
        "schema": "lure-review-continuity-v1",
        "scenario_sha256": DIGEST,
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "feasible": True,
        "minimum_added": 0,
        "bottleneck": None,
        "committed": {"max_outage": [0, 0, 1], "critical_starts": [0, 1]},
        "surge": {"max_outage": [1, 1, 1], "critical_starts": []},
    }
    assert scenario.read_bytes() == EXAMPLE


def test_exit_one_preserves_overload_witness_without_modes(scenario, capsys):
    # Spare slots at 0 cannot cover cases that arrive at 1.
    raw = _scenario((0, 3, 0), (3, 1, 0), (0, 0, 1))
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    assert _run(capsys, scenario, PIN, digest, expected=1) == {
        "schema": "lure-review-continuity-v1",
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


def test_full_horizon_and_byte_limit_with_every_start_critical(scenario, capsys):
    rows = [(1, 0, 1)] * 3660
    raw = _scenario(*rows, within=0).ljust(LIMIT)
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    report = _run(capsys, scenario, PIN, digest)
    assert report["scenario_sha256"] == digest
    assert report["periods"] == report["arrived"] == report["minimum_added"] == 3660
    mode = {"max_outage": [0] * 3660, "critical_starts": list(range(3660))}
    assert report["committed"] == report["surge"] == mode
    for invalid in (raw + b" ", _scenario(*rows, (1, 0, 1), within=0)):
        scenario.write_bytes(invalid)
        _run(capsys, scenario, expected=2)


def test_pin_rejects_line_ending_change(scenario, capsys):
    scenario.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    _run(capsys, scenario, PIN, DIGEST, expected=2)


@pytest.mark.parametrize("command", ["review-delay", "plan-review", "stress-review"])
def test_misplaced_pins_and_mixed_help_are_private_errors(command, scenario, capsys):
    for argv in (
        [PIN, DIGEST, command, str(scenario)],
        [DIGEST, command, str(scenario)],
        ["--help", command, str(scenario)],
        [command, "--help", str(scenario), PIN, DIGEST],
        [command, str(scenario), PIN, DIGEST, "-h"],
    ):
        with pytest.raises(SystemExit) as caught:
            cli.main(argv)
        assert caught.value.code == 2
        out, err = capsys.readouterr()
        assert not out and "--help" in err
        assert DIGEST not in err and "PRIVATE_" not in err


@pytest.mark.parametrize("flags", [[], [PIN, DIGEST]])
def test_rechecks_bytes_after_analysis_before_printing(scenario, capsys, monkeypatch, flags):
    from lurebench import review_continuity

    analyze = review_continuity.review_continuity
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # Same length and parsed scenario.

    def change_source(data):
        report = analyze(data)
        scenario.write_bytes(changed)
        return report

    monkeypatch.setattr(review_continuity, "review_continuity", change_source)
    _run(capsys, scenario, *flags, expected=2)
    assert scenario.read_bytes() == changed


def test_invalid_arguments_are_private_and_never_write_a_report(scenario, capsys):
    output = scenario.parent / "PRIVATE_report.json"
    for args in (
        [PIN, DIGEST],
        [scenario, PIN],
        [scenario, PIN, ""],
        [scenario, PIN, DIGEST.upper()],
        [scenario, PIN, "PRIVATE_bad_pin"],
        [scenario, "--expected-sha", DIGEST],
        [scenario, PIN, DIGEST, f"{PIN}={DIGEST}"],
        [scenario, f"{PIN}=PRIVATE_first", PIN, DIGEST],
        [scenario, "--PRIVATE_unknown=PRIVATE_value"],
        [scenario, PIN, DIGEST, output],
        [scenario, "--out", output],
    ):
        _run(capsys, *args, expected=2)
    assert not output.exists()
    assert scenario.read_bytes() == EXAMPLE


@pytest.mark.parametrize(
    "raw",
    [
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b" {}",
        EXAMPLE.replace(b'"base": 2', b'"base": 0, "base": 2', 1),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        _scenario((1, 0, 0)),  # Missing the deadline period, not a valid overload.
    ],
)
def test_invalid_input_is_private_even_with_matching_pin(scenario, capsys, raw):
    scenario.write_bytes(raw)
    _run(capsys, scenario, PIN, sha256(raw).hexdigest(), expected=2)


def test_missing_or_linked_sources_are_private(scenario, capsys):
    link = scenario.parent / "PRIVATE_link"
    _run(capsys, link, expected=2)
    link.symlink_to(scenario)
    _run(capsys, link, PIN, DIGEST, expected=2)
    source = scenario.parent / "PRIVATE_source"
    source.mkdir()
    (source / scenario.name).write_bytes(EXAMPLE)
    alias = scenario.parent / "PRIVATE_alias"
    alias.symlink_to(source, target_is_directory=True)
    _run(capsys, alias / scenario.name, PIN, DIGEST, expected=2)
