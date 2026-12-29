"""Exercise the offline pilot-replication command with synthetic, pinned files."""

import json
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurebench import cli, local_io, pilot_replication

COMMAND = "pilot-replication"
PIN = "--expected-sha256"
PLAN = {
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "0123456789abcdef" * 2,
    "slots": 10,
    "target_seconds": 60,
}


def _raw(data):
    return json.dumps(data).encode() + b"\r\n"


def _pin(path):
    return sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def plan(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_plan.json"
    path.write_bytes(_raw(PLAN))
    return path


def _attempt(plan, slot, outcome="verified", elapsed=None, *, name=None, **changes):
    row = {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": _pin(plan),
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
    }
    path = plan.with_name(f"PRIVATE_attempt_{name or slot}.json")
    path.write_bytes(_raw({**row, **changes}))
    return path


def _args(plan, *attempts):
    args = [str(plan), PIN, _pin(plan)]
    for path in attempts:
        args.extend(["--attempt", str(path), _pin(path)])
    return args


def _run(capsysbinary, *args, expected=0):
    try:
        status = cli.main([COMMAND, *map(str, args)])
    except SystemExit as exc:
        assert expected == 2  # argparse failures
        status = exc.code
    out, err = capsysbinary.readouterr()
    assert status == expected, (out, err)
    assert b"PRIVATE_" not in out + err and b"Traceback" not in out + err
    assert not re.search(rb"[a-fA-F0-9]{32}", err)
    if expected == 2:
        assert out == b"" and err.strip()
        return
    assert err == b""
    report = json.loads(out)
    assert out == json.dumps(report, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return out


def test_mixed_roster_prints_only_canonical_summary_and_replays_in_any_order(plan, capsysbinary):
    # Approval lines are in numeric slot order, not filename or submission order.
    rows = {
        1: _attempt(plan, 1, "setup_failed", 1),
        2: _attempt(plan, 2, elapsed=60),
        3: _attempt(plan, 3, "run_failed"),
        4: _attempt(plan, 4, "stopped", 15),
        5: _attempt(plan, 5, "verification_failed", 30),
        6: _attempt(plan, 6, elapsed=61),
        10: _attempt(plan, 10),
    }
    lines = "".join(f"{slot}:{_pin(path)}\n" for slot, path in rows.items())
    expected = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": _pin(plan),
        "evidence_sha256": sha256(lines.encode()).hexdigest(),
        "slots": 10,
        "target_seconds": 60,
        "reported": 7,
        "missing": 3,
        "outcomes": {
            "verified": 3, "setup_failed": 1, "run_failed": 1,
            "verification_failed": 1, "stopped": 1,
        },
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 1},
        "possible_verified": {"low": 3, "high": 6},
        "possible_within_target": {"low": 1, "high": 5},
    }
    canonical = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    originals = {path: path.read_bytes() for path in (plan, *rows.values())}
    result = subprocess.run(
        [sys.executable, "-B", "-m", "lurebench.cli", COMMAND, *_args(plan, *rows.values())],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=30,
    )
    assert (result.returncode, result.stderr, result.stdout) == (0, b"", canonical)
    summary = plan.with_name("PRIVATE_summary.json")
    summary.write_bytes(canonical)
    args = _args(plan, *reversed(rows.values()))
    assert _run(capsysbinary, *args, f"--verify={summary}") == canonical
    assert {path: path.read_bytes() for path in plan.parent.iterdir()} == {
        **originals, summary: canonical,
    }


def test_no_attempts_means_every_slot_is_missing(plan, capsysbinary):
    report = json.loads(_run(capsysbinary, plan, f"{PIN}={_pin(plan)}"))
    assert report["reported"] == 0 and report["missing"] == report["slots"] == 10
    assert report["evidence_sha256"] == sha256(b"").hexdigest()
    assert report["outcomes"] == {
        "verified": 0, "setup_failed": 0, "run_failed": 0, "verification_failed": 0, "stopped": 0,
    }
    assert report["verified_timing"] == {"within_target": 0, "over_target": 0, "unknown": 0}
    assert report["possible_verified"] == report["possible_within_target"] == {"low": 0, "high": 10}


@pytest.mark.parametrize("ending", [b"", b"\r\n", b" \n", b"\nPRIVATE_trailer"])
def test_verify_requires_exact_bytes_and_never_replaces_summary(plan, capsysbinary, ending):
    args = _args(plan, _attempt(plan, 2))
    summary = plan.with_name("PRIVATE_summary.json")
    changed = _run(capsysbinary, *args).removesuffix(b"\n") + ending
    summary.write_bytes(changed)
    _run(capsysbinary, *args, "--verify", summary, expected=2)
    assert summary.read_bytes() == changed


def test_reapproved_attempt_with_same_counts_invalidates_old_summary(plan, capsysbinary):
    attempt = _attempt(plan, 3, "stopped")
    args = _args(plan, attempt)
    summary = plan.with_name("PRIVATE_summary.json")
    summary.write_bytes(_run(capsysbinary, *args))
    attempt.write_bytes(attempt.read_bytes().replace(b"\r\n", b"\n"))
    _run(capsysbinary, *args, expected=2)  # Stale attempt pin.
    _run(capsysbinary, *_args(plan, attempt), "--verify", summary, expected=2)
    fresh = json.loads(_run(capsysbinary, *_args(plan, attempt)))
    old = json.loads(summary.read_bytes())
    assert fresh.pop("evidence_sha256") != old.pop("evidence_sha256")
    assert fresh == old


def test_plan_pin_and_embedded_binding_cover_exact_plan_bytes(plan, capsysbinary):
    attempt = _attempt(plan, 1, "setup_failed")
    args = _args(plan)
    plan.write_bytes(plan.read_bytes().replace(b"\r\n", b"\n"))
    _run(capsysbinary, *args, expected=2)
    _run(capsysbinary, *_args(plan, attempt), expected=2)


def test_each_attempt_pin_belongs_to_its_own_path(plan, capsysbinary):
    first, second = _attempt(plan, 2), _attempt(plan, 7, "stopped")
    _run(
        capsysbinary, *_args(plan), "--attempt", first, _pin(second),
        "--attempt", second, _pin(first), expected=2,
    )


@pytest.mark.parametrize(
    "conflict",
    [
        pytest.param(None, id="same-file"),
        pytest.param({"slot": 2, "outcome": "stopped"}, id="same-slot"),
        pytest.param({"slot": 9, "manifest_sha256": f"{2:064x}"}, id="same-manifest"),
        pytest.param({"slot": 11}, id="outside-plan"),
    ],
)
def test_no_silent_merges_or_dropped_returns(plan, capsysbinary, conflict):
    first = _attempt(plan, 2)
    other = _attempt(plan, 7, "run_failed")
    last = first if conflict is None else _attempt(plan, name="last", **conflict)
    _run(capsysbinary, *_args(plan, first, other, last), expected=2)


@pytest.mark.parametrize("which", ["plan", "attempt"])
@pytest.mark.parametrize("raw", [b"", b"PRIVATE_invalid\xff", b'{"PRIVATE_field":"PRIVATE_value"}'])
def test_invalid_documents_do_not_leak_even_with_matching_pins(plan, capsysbinary, which, raw):
    first, last = _attempt(plan, 1), _attempt(plan, 2)
    (plan if which == "plan" else last).write_bytes(raw)
    _run(capsysbinary, *_args(plan, first, last), expected=2)


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_is_standalone_only(plan, capsysbinary, flag):
    with pytest.raises(SystemExit) as exc:
        cli.main([COMMAND, flag])
    assert exc.value.code == 0
    out, err = capsysbinary.readouterr()
    assert not err
    assert all(option in out for option in (b"--expected-sha256", b"--attempt", b"--verify"))
    _run(capsysbinary, flag, *_args(plan), expected=2)
    _run(capsysbinary, *_args(plan), flag, "PRIVATE_extra", expected=2)


def test_required_and_unique_options_cannot_be_silently_overridden(plan, capsysbinary):
    args = _args(plan)
    summary = plan.with_name("PRIVATE_summary.json")
    original = _run(capsysbinary, *args)
    summary.write_bytes(original)
    for invalid in (
        (PIN, _pin(plan)),
        (plan,),
        (plan, PIN),
        (plan, PIN, "PRIVATE_bad_pin"),
        (plan, PIN, _pin(plan).upper()),
        (plan, "--expected-sha", _pin(plan)),
        (*args, f"{PIN}={_pin(plan)}"),
        (f"{PIN}=PRIVATE_first", *args),
        (*args, "--verify", summary, f"--verify={summary}"),
        (*args, f"--verify={plan}", "--verify", summary),
        (*args, "--ver", summary),
    ):
        _run(capsysbinary, *invalid, expected=2)
    assert summary.read_bytes() == original


def test_malformed_pairs_and_unrecognized_arguments_are_private(plan, capsysbinary):
    attempt = _attempt(plan, 2)
    output = plan.with_name("PRIVATE_output.json")
    for extra in (
        ("--attempt",),
        ("--attempt", attempt),
        ("--attempt", attempt, "PRIVATE_bad_pin"),
        ("--attempt", attempt, _pin(attempt).upper()),
        ("--attempt", attempt, _pin(attempt), "PRIVATE_extra"),
        ("--att", attempt, _pin(attempt)),
        ("--verify",),
        ("--verify", output),
        ("--PRIVATE_unknown=PRIVATE_value",),
        ("--PRIVATE_unknown", _pin(attempt)),
        ("-hPRIVATE_extra",),
        ("--out", output),
    ):
        _run(capsysbinary, *_args(plan), *extra, expected=2)
    assert not output.exists()


def test_maximum_roster_and_rejection_before_io_for_201st_pair(plan, capsysbinary, monkeypatch):
    plan.write_bytes(_raw(dict(PLAN, slots=200)))
    attempts = [_attempt(plan, slot, elapsed=1) for slot in range(1, 201)]
    args = _args(plan, *attempts)
    report = json.loads(_run(capsysbinary, *args))
    assert report["reported"] == report["outcomes"]["verified"] == 200
    assert report["missing"] == 0
    read = Mock(wraps=local_io.read_regular_file)
    monkeypatch.setattr(local_io, "read_regular_file", read)
    _run(capsysbinary, *args, "--attempt", attempts[0], _pin(attempts[0]), expected=2)
    read.assert_not_called()


def test_exact_file_limit_and_one_more_byte_with_fresh_pins(plan, capsysbinary, monkeypatch):
    plan.write_bytes(plan.read_bytes().ljust(4096))
    attempt = _attempt(plan, 1)
    attempt.write_bytes(attempt.read_bytes().ljust(4096))
    summary = plan.with_name("PRIVATE_summary.json")
    output = _run(capsysbinary, *_args(plan, attempt))
    summary.write_bytes(output.ljust(4097))
    # A mismatch alone wouldn't prove the CLI bounded the read before analysis.
    analyze = Mock(wraps=pilot_replication.replication_report)
    monkeypatch.setattr(pilot_replication, "replication_report", analyze)
    _run(capsysbinary, *_args(plan, attempt), "--verify", summary, expected=2)
    attempt.write_bytes(attempt.read_bytes() + b" ")
    _run(capsysbinary, *_args(plan, attempt), expected=2)
    plan.write_bytes(plan.read_bytes() + b" ")
    _run(capsysbinary, *_args(plan), expected=2)
    analyze.assert_not_called()


def test_internal_failure_never_echoes_paths_or_pins(plan, capsysbinary, monkeypatch):
    attempt = _attempt(plan, 1)
    failure = RuntimeError(f"PRIVATE_details: {attempt} {_pin(attempt)}")
    analyze = Mock(side_effect=failure)
    monkeypatch.setattr(pilot_replication, "replication_report", analyze)
    _run(capsysbinary, *_args(plan, attempt), expected=2)
    analyze.assert_called_once()


@pytest.mark.parametrize("source", ["plan", "attempt", "summary"])
def test_missing_and_linked_inputs_fail_without_output(plan, capsysbinary, source):
    attempt = _attempt(plan, 1)
    summary = plan.with_name("PRIVATE_summary.json")
    summary.write_bytes(_run(capsysbinary, *_args(plan, attempt)))
    original = {"plan": plan, "attempt": attempt, "summary": summary}[source]
    args = [*_args(plan, attempt), "--verify", str(summary)]
    link = original.with_name("PRIVATE_link.json")
    index = args.index(str(original))
    args[index] = str(link)
    _run(capsysbinary, *args, expected=2)
    assert not link.exists()
    link.symlink_to(original)
    _run(capsysbinary, *args, expected=2)
    alias = plan.with_name("PRIVATE_parent")
    alias.symlink_to(plan.parent, target_is_directory=True)
    args[index] = str(alias / original.name)
    _run(capsysbinary, *args, expected=2)


@pytest.mark.parametrize("source", ["plan", "attempt", "summary"])
def test_changed_input_after_analysis_suppresses_summary(plan, capsysbinary, monkeypatch, source):
    attempt = _attempt(plan, 1)
    args = _args(plan, attempt)
    summary = plan.with_name("PRIVATE_summary.json")
    summary.write_bytes(_run(capsysbinary, *args))
    path = {"plan": plan, "attempt": attempt, "summary": summary}[source]
    changed = path.read_bytes()[:-1] + b" "  # Same length and JSON, different bytes.
    analyze = pilot_replication.replication_report

    def change_after_analysis(*args, **kwargs):
        result = analyze(*args, **kwargs)
        path.write_bytes(changed)
        return result

    monkeypatch.setattr(pilot_replication, "replication_report", change_after_analysis)
    _run(capsysbinary, *args, "--verify", summary, expected=2)
    assert path.read_bytes() == changed
