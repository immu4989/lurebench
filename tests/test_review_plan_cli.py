"""Offline plan-review CLI contracts using only synthetic capacity scenarios."""

import json
import re
from hashlib import sha256

import pytest

from lurebench import cli, review_plan

PIN = "--expected-sha256"
LIMIT = 256 * 1024


def _scenario(*rows, within=1):
    data = {
        "schema": "lure-review-capacity-v1",
        "within": within,
        "periods": [{"arrived": a, "base": b, "standby": s} for a, b, s in rows],
    }
    return json.dumps(data).encode() + b"\r\n"


EXAMPLE = _scenario((2, 0, 2), (2, 2, 0), (0, 0, 0))
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def scenario(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_scenario.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *args, expected=0):
    try:
        status = cli.main(["plan-review", *map(str, args)])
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
    assert len(out.encode("utf-8")) <= LIMIT
    report = json.loads(out)
    assert out.strip() == json.dumps(report, separators=(",", ":"), allow_nan=False)
    assert report["feasible"] is (expected == 0)
    return report


@pytest.mark.parametrize("flags", [[], [PIN, DIGEST], [f"{PIN}={DIGEST}"]])
def test_feasible_stdout_includes_exact_scenario_digest(scenario, capsys, flags):
    assert _run(capsys, scenario, *flags) == {
        "schema": "lure-review-plan-v1",
        "scenario_sha256": DIGEST,
        "within": 1,
        "periods": 3,
        "arrived": 4,
        "feasible": True,
        "minimum_added": 2,
        "schedule": [
            {"added": 2, "closed": 2, "open": 0},
            {"added": 0, "closed": 2, "open": 0},
            {"added": 0, "closed": 0, "open": 0},
        ],
        "bottleneck": None,
    }
    assert scenario.read_bytes() == EXAMPLE


def test_exit_one_emits_pinned_bottleneck_not_a_partial_schedule(scenario, capsys):
    # Only [1, 2] is overloaded: unused capacity at 0 predates all arrivals.
    raw = _scenario((0, 3, 0), (3, 1, 1), (0, 0, 0))
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    assert _run(capsys, scenario, PIN, digest, expected=1) == {
        "schema": "lure-review-plan-v1",
        "scenario_sha256": digest,
        "within": 1,
        "periods": 3,
        "arrived": 3,
        "feasible": False,
        "minimum_added": None,
        "schedule": None,
        "bottleneck": {"start": 1, "end": 2, "required": 3, "available": 2, "shortfall": 1},
    }


def test_maximum_horizon_fits_both_file_limits(scenario, capsys):
    # Force six-digit added/closed counts and nine-digit backlogs until the last row.
    rows = [(10**9, 0, 100_000)] + [(0, 0, 100_000)] * 3658 + [(0, 0, 634_100_000)]
    raw = _scenario(*rows, within=3659).ljust(LIMIT)
    scenario.write_bytes(raw)
    digest = sha256(raw).hexdigest()
    report = _run(capsys, scenario, PIN, digest)
    assert report["scenario_sha256"] == digest
    assert report["minimum_added"] == 10**9
    assert report["periods"] == len(report["schedule"]) == 3660
    assert report["schedule"][-1] == {"added": 634_100_000, "closed": 634_100_000, "open": 0}

    scenario.write_bytes(raw + b" ")
    _run(capsys, scenario, expected=2)


def test_pin_rejects_even_a_line_ending_change(scenario, capsys):
    scenario.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    _run(capsys, scenario, PIN, DIGEST, expected=2)


def test_invalid_arguments_fail_privately_without_replacing_files(scenario, capsys):
    report = scenario.parent / "PRIVATE_report.json"
    report.write_bytes(b"PRIVATE_existing")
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
        [scenario, PIN, DIGEST, report],
        [scenario, "--out", report],
    ):
        _run(capsys, *args, expected=2)
    assert report.read_bytes() == b"PRIVATE_existing"
    assert scenario.read_bytes() == EXAMPLE


@pytest.mark.parametrize(
    "raw",
    [
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b"\xff",
        EXAMPLE + b" {}",
        b'{"within": 0, ' + EXAMPLE[1:],
        EXAMPLE.replace(b'"base": 0', b'"base": 1, "base": 0', 1),
        EXAMPLE.replace(b'"base": 0', b'"base": NaN', 1),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        _scenario((1, 0, 0)),  # Incomplete horizon, not an infeasibility proof.
    ],
)
def test_invalid_scenario_is_private_even_with_matching_pin(scenario, capsys, raw):
    scenario.write_bytes(raw)
    _run(capsys, scenario, PIN, sha256(raw).hexdigest(), expected=2)


def test_missing_and_linked_sources_fail_privately(scenario, capsys):
    link = scenario.parent / "PRIVATE_link.json"
    _run(capsys, link, expected=2)
    link.symlink_to(scenario)
    _run(capsys, link, PIN, DIGEST, expected=2)


def test_source_change_during_planning_suppresses_stdout(scenario, capsys, monkeypatch):
    plan = review_plan.plan_review

    def change_source(data):
        result = plan(data)
        scenario.write_bytes(EXAMPLE.replace(b" ", b"\t", 1))
        return result

    monkeypatch.setattr(review_plan, "plan_review", change_source)
    _run(capsys, scenario, PIN, DIGEST, expected=2)
