"""Offline reserve-review CLI contracts using synthetic capacity counts only."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli, review_reserve

CMD = "reserve-review"
EXTRA = "--extra"
PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _scenario(*rows, within=1):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }
    return json.dumps(data).encode() + b"\r\n"


EXAMPLE = _scenario((2, 2, 0), (2, 2, 2), (0, 0, 0))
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
    assert type(report["extra"]) is int
    return report


@pytest.mark.parametrize(
    "flags",
    [[EXTRA, "2"], [EXTRA, "0002", PIN, DIGEST], [f"{PIN}={DIGEST}", "--extra=2"]],
)
def test_reference_plan_binds_exact_bytes_and_normalizes_extra(scenario, capsys, flags):
    plan = _run(capsys, CMD, scenario, *flags)
    # Any one of these paid intervals proves the two slots at period 1.
    assert plan.pop("lower_bound") in ([[0, 1, 2]], [[0, 2, 2]], [[1, 1, 2]], [[1, 2, 2]])
    assert plan == {
        "schema": "lure-review-reserve-v1",
        "scenario_sha256": DIGEST,
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "extra": 2,
        "feasible": True,
        "minimum_reserved": 2,
        "reserved": [0, 2, 0],
        "bottleneck": None,
    }
    assert scenario.read_bytes() == EXAMPLE


def test_zero_extra_keeps_a_full_schedule_and_empty_proof(scenario, capsys):
    plan = _run(capsys, CMD, "--extra=000", scenario)
    assert plan["extra"] == plan["minimum_reserved"] == 0
    assert plan["reserved"] == [0, 0, 0]
    assert plan["lower_bound"] == []
    assert plan["bottleneck"] is None


def test_leading_zeros_do_not_count_toward_the_integer_conversion_limit(scenario, capsys):
    plan = _run(capsys, CMD, scenario, EXTRA, "0" * 5000 + "2")
    assert plan["extra"] == 2
    assert plan["reserved"] == [0, 2, 0]


def test_exit_one_returns_only_a_pinned_shortage_proof(scenario, capsys):
    plan = _run(capsys, CMD, scenario, PIN, DIGEST, EXTRA, "3", expected=1)
    assert plan.pop("bottleneck") in (
        {"start": 0, "end": 2, "required": 7, "available": 6, "shortfall": 1},
        {"start": 1, "end": 2, "required": 5, "available": 4, "shortfall": 1},
    )
    assert plan == {
        "schema": "lure-review-reserve-v1",
        "scenario_sha256": DIGEST,
        "periods": 3,
        "within": 1,
        "arrived": 4,
        "extra": 3,
        "feasible": False,
        "minimum_reserved": None,
        "reserved": None,
        "lower_bound": None,
    }


def test_maximum_horizon_and_proof_fit_both_byte_limits(scenario, capsys):
    # Same-day service forces a billion prepaid slots even on each quiet day.
    # No interval can prove more, so every singleton must appear in the proof.
    k = 10**9
    rows = [(k, k, k)] + [(0, 0, k)] * 3659
    raw = _scenario(*rows, within=0).ljust(LIMIT)
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    plan = _run(capsys, CMD, scenario, EXTRA, k, PIN, digest)
    assert plan["scenario_sha256"] == digest
    assert plan["periods"] == 3660
    assert plan["arrived"] == plan["extra"] == k
    assert plan["minimum_reserved"] == 3660 * k
    assert plan["reserved"] == [k] * 3660
    assert plan["lower_bound"] == [[i, i, i] for i in range(3660)]
    assert plan["bottleneck"] is None


def test_maximum_extra_is_valid_even_when_it_cannot_fit(scenario, capsys):
    rows = [(10**9, 10**9, 10**9)] + [(0, 10**9, 10**9)] * 3659
    scenario.write_bytes(_scenario(*rows, within=3659))
    plan = _run(capsys, CMD, scenario, EXTRA, f"000{10**13}", expected=1)
    assert plan["extra"] == 10**13
    assert plan["bottleneck"] == {
        "start": 0,
        "end": 3659,
        "required": 10**13 + 10**9,
        "available": 7320 * 10**9,
        "shortfall": 2681 * 10**9,
    }


@pytest.mark.parametrize(
    "value",
    [
        "",
        "-0",
        "-1",
        "+2",
        " 2",
        "2 ",
        "2\n",
        "1_0",
        "2.0",
        "2e0",
        "0x2",
        "٢",
        "２",
        "0२",
        "true",
        "PRIVATE_count",
        str(10**13 + 1),
        pytest.param("9" * 5000, id="oversized"),
    ],
)
def test_extra_requires_bounded_ascii_decimal(scenario, capsys, value):
    _run(capsys, CMD, scenario, EXTRA, value, PIN, DIGEST, expected=2)


def test_missing_repeated_and_misplaced_arguments_fail_privately(scenario, capsys):
    output = scenario.parent / "PRIVATE_report.json"
    output.write_bytes(b"PRIVATE_existing")
    cmd = [CMD, scenario, EXTRA, "2"]
    for argv in (
        [CMD, scenario],
        [CMD, scenario, EXTRA],
        [CMD, scenario, "--extra="],
        [CMD, scenario, "--extr", "2"],
        [*cmd, EXTRA, "2"],
        [CMD, "--extra=0", scenario, EXTRA, "2"],
        [*cmd, "--extra=3"],
        [EXTRA, "2", CMD, scenario],
        [PIN, DIGEST, *cmd],
        [CMD, EXTRA, "2", PIN, DIGEST],
        [*cmd, PIN],
        [*cmd, PIN, ""],
        [*cmd, PIN, DIGEST.upper()],
        [*cmd, PIN, "PRIVATE_bad_pin"],
        [*cmd, "--expected-sha", DIGEST],
        [*cmd, PIN, DIGEST, f"{PIN}={DIGEST}"],
        [*cmd, f"{PIN}=PRIVATE_first", PIN, DIGEST],
        [*cmd, PIN, DIGEST, "--help"],
        [*cmd, "--PRIVATE_unknown=PRIVATE_value"],
        [*cmd, PIN, DIGEST, output],
        [*cmd, "--out", output],
    ):
        _run(capsys, *argv, expected=2)
    assert output.read_bytes() == b"PRIVATE_existing"
    assert scenario.read_bytes() == EXAMPLE


def test_pin_rejects_even_a_line_ending_change(scenario, capsys):
    scenario.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    _run(capsys, CMD, scenario, EXTRA, "2", PIN, DIGEST, expected=2)


def test_invalid_scenarios_are_private_even_with_matching_pin(scenario, capsys):
    for raw in (
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b"\xff",
        EXAMPLE + b" {}",
        EXAMPLE.replace(b'"base": 2', b'"base": 0, "base": 2', 1),
        EXAMPLE.replace(b'"base": 2', b'"base": NaN', 1),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        b'{"extra": 2, ' + EXAMPLE[1:],
        _scenario((1, True, 0), within=0),
        _scenario((0, 0, 0), within=0),  # K cannot replace baseline arrivals.
        _scenario((1, 0, 0)),  # Missing deadline period, not an overload.
        _scenario(*[(1, 1, 0)] * 3661, within=0),
        EXAMPLE.ljust(LIMIT + 1),
    ):
        scenario.write_bytes(raw)
        _run(capsys, CMD, scenario, EXTRA, "2", PIN, sha256(raw).hexdigest(), expected=2)


def test_missing_directory_and_linked_sources_fail_privately(scenario, capsys):
    link = scenario.parent / "PRIVATE_link.json"
    _run(capsys, CMD, link, EXTRA, "2", expected=2)
    link.symlink_to(scenario)
    source = scenario.parent / "PRIVATE_source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (nested / scenario.name).write_bytes(EXAMPLE)
    alias = scenario.parent / "PRIVATE_alias"
    alias.symlink_to(source, target_is_directory=True)
    for path in (source, link, alias / nested.name / scenario.name):
        _run(capsys, CMD, path, EXTRA, "2", PIN, DIGEST, expected=2)


@pytest.mark.parametrize("flags", [[], [PIN, DIGEST]])
@pytest.mark.parametrize("extra", [2, 3])
def test_rechecks_bytes_before_printing_either_proof(scenario, capsys, monkeypatch, flags, extra):
    reserve = review_reserve.reserve_review
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # Same length and parsed scenario.

    def change_source(data, extra):
        result = reserve(data, extra)
        scenario.write_bytes(changed)
        return result

    monkeypatch.setattr(review_reserve, "reserve_review", change_source)
    _run(capsys, CMD, scenario, EXTRA, extra, *flags, expected=2)
    assert scenario.read_bytes() == changed
