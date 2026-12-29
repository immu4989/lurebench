"""Offline CLI contract for the pinned, paired synthetic pilot."""

import json
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurebench import cli, local_io, pilot_comparison

COMMAND = "pilot-comparison"
PIN = "--expected-sha256"
BASELINE = {
    1: ("verified", 60), 2: ("setup_failed", 5), 3: ("run_failed", None),
    4: ("verified", 55), 5: ("verified", 45), 6: ("verified", None),
}
CANDIDATE = {
    2: ("verification_failed", 10), 4: ("verified", 55),
    6: ("verified", 60), 3: ("verified", 40),
}
# In baseline order, candidate slots are 2, 4, 6, 5, 1, 3. Neither the file
# order nor the CLI argument order should define which attempts are compared.
PAIRS = (
    (4, 5, "candidate"), (2, 4, "baseline"), (6, 3, "baseline"),
    (1, 2, "candidate"), (5, 1, "baseline"), (3, 6, "baseline"),
)
ATTEMPTS = [("baseline", slot) for slot in BASELINE] + [("candidate", slot) for slot in CANDIDATE]
SOURCES = ("pairing", "baseline-plan", "candidate-plan", "baseline-1", "candidate-4", "summary")


def _pin(path):
    return sha256(path.read_bytes()).hexdigest()


def _encode(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _files(root, *, pad=False):
    files = {"summary": root / "PRIVATE_summary.json"}

    def save(name, record, limit=4096):
        path = root / f"PRIVATE_{name}.json"
        raw = json.dumps(record).encode() + b"\r\n"
        path.write_bytes(raw.ljust(limit) if pad else raw)
        files[name] = path

    for arm, study, rows in (("baseline", "ab", BASELINE), ("candidate", "cd", CANDIDATE)):
        save(f"{arm}-plan", {
            "schema": "lure-pilot-replication-plan-v1", "study_id": study * 16,
            "slots": 6, "target_seconds": 60,
        })
        for slot, (outcome, seconds) in rows.items():
            name = f"{arm}-{slot}"
            manifest = sha256(name.encode()).hexdigest() if outcome == "verified" else None
            save(name, {
                "schema": "lure-pilot-attempt-v1", "plan_sha256": _pin(files[f"{arm}-plan"]),
                "slot": slot, "outcome": outcome, "elapsed_seconds": seconds,
                "manifest_sha256": manifest,
            })
    save("pairing", {
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": _pin(files["baseline-plan"]),
        "candidate_plan_sha256": _pin(files["candidate-plan"]),
        "baseline_revision_sha256": "a" * 64, "candidate_revision_sha256": "b" * 64,
        "pairs": [
            {"baseline_slot": a, "candidate_slot": b, "first": first} for a, b, first in PAIRS
        ],
    }, limit=32768)
    return files


@pytest.fixture
def pilot(tmp_path):
    return _files(tmp_path.resolve())


def _args(pilot, attempts=ATTEMPTS):
    args = [
        pilot["pairing"], PIN, _pin(pilot["pairing"]),
        "--baseline-plan", pilot["baseline-plan"], "--candidate-plan", pilot["candidate-plan"],
    ]
    for arm, slot in attempts:
        path = pilot[f"{arm}-{slot}"]
        args.extend([f"--{arm}-attempt", path, _pin(path)])
    return args


def _run(capsysbinary, *args, expected=0):
    try:
        status = cli.main([COMMAND, *map(str, args)])
    except SystemExit as exc:
        assert expected == 2  # argparse exits on malformed arguments.
        status = exc.code
    out, err = capsysbinary.readouterr()
    assert status == expected, (out, err)
    assert b"PRIVATE_" not in out + err and b"Traceback" not in out + err
    assert not re.search(rb"[a-fA-F0-9]{32}", err)
    if expected == 2:
        assert out == b"" and err.strip()
    else:
        assert not err and len(out) <= 4096
        assert out == _encode(json.loads(out))
    return out


def _expected(pilot):
    def arm_summary(arm, rows):
        pins = {slot: _pin(pilot[f"{arm}-{slot}"]) for slot in rows}
        lines = "".join(f"{slot}:{pins[slot]}\n" for slot in sorted(pins))
        return {
            "schema": "lure-pilot-replication-v1", "plan_sha256": _pin(pilot[f"{arm}-plan"]),
            "evidence_sha256": sha256(lines.encode()).hexdigest(),
            "slots": 6, "target_seconds": 60, "reported": len(rows), "missing": 6 - len(rows),
        }

    return {
        "schema": "lure-pilot-comparison-v1", "pairing_sha256": _pin(pilot["pairing"]),
        "slots": 6, "target_seconds": 60, "planned_first": {"baseline": 4, "candidate": 2},
        "baseline": {
            **arm_summary("baseline", BASELINE),
            "outcomes": {"verified": 4, "setup_failed": 1, "run_failed": 1,
                         "verification_failed": 0, "stopped": 0},
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 1},
            "possible_verified": {"low": 4, "high": 4},
            "possible_within_target": {"low": 3, "high": 4},
        },
        "candidate": {
            **arm_summary("candidate", CANDIDATE),
            "outcomes": {"verified": 3, "setup_failed": 0, "run_failed": 0,
                         "verification_failed": 1, "stopped": 0},
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 0},
            "possible_verified": {"low": 3, "high": 5},
            "possible_within_target": {"low": 3, "high": 5},
        },
        "verified": {
            "gains": {"low": 2, "high": 2}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 1}, "both": 1, "neither": 0, "unresolved": 2,
        },
        "within_target": {
            "gains": {"low": 2, "high": 3}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 2}, "both": 0, "neither": 0, "unresolved": 3,
        },
    }


def test_six_slots_emit_only_canonical_aggregates_and_replay_in_any_order(pilot, capsysbinary):
    root = pilot["pairing"].parent
    originals = {path: path.read_bytes() for path in root.iterdir()}
    expected = _encode(_expected(pilot))
    result = subprocess.run(
        [sys.executable, "-B", "-m", "lurebench.cli", COMMAND, *_args(pilot)],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30,
    )
    assert (result.returncode, result.stderr, result.stdout) == (0, b"", expected)
    summary = pilot["summary"]
    summary.write_bytes(result.stdout)
    mixed = ATTEMPTS[1::2] + ATTEMPTS[::2]
    assert _run(capsysbinary, *_args(pilot, mixed)) == expected
    assert _run(capsysbinary, *_args(pilot, reversed(ATTEMPTS)), f"--verify={summary}") == expected
    assert {path: path.read_bytes() for path in root.iterdir()} == {**originals, summary: expected}


def test_no_returns_keeps_all_planned_pairs(pilot, capsysbinary):
    report = json.loads(_run(capsysbinary, *_args(pilot, [])))
    for arm in ("baseline", "candidate"):
        assert report[arm]["reported"] == 0 and report[arm]["missing"] == 6
    for metric in ("verified", "within_target"):
        assert report[metric]["unresolved"] == 6
        assert report[metric]["change"] == {"low": -6, "high": 6}


@pytest.mark.parametrize("arm", ["baseline", "candidate"])
def test_omitted_failure_becomes_missing_but_cannot_replay(pilot, capsysbinary, arm):
    summary = pilot["summary"]
    original = _run(capsysbinary, *_args(pilot))
    summary.write_bytes(original)
    # Slot 2 is a setup failure in one arm and a verification failure in the other.
    args = _args(pilot, [item for item in ATTEMPTS if item != (arm, 2)])
    changed = json.loads(_run(capsysbinary, *args))
    assert changed[arm]["missing"] == json.loads(original)[arm]["missing"] + 1
    assert changed["verified"]["change"] == (
        {"low": -2, "high": 1} if arm == "baseline" else {"low": -1, "high": 2}
    )
    _run(capsysbinary, *args, "--verify", summary, expected=2)
    assert summary.read_bytes() == original


@pytest.mark.parametrize("ending", [b"", b"\r\n", b" \n", b"\nPRIVATE_trailer"])
def test_verify_requires_exact_summary_bytes(pilot, capsysbinary, ending):
    summary = pilot["summary"]
    altered = _encode(_expected(pilot)).removesuffix(b"\n") + ending
    summary.write_bytes(altered)
    _run(capsysbinary, *_args(pilot), "--verify", summary, expected=2)
    assert summary.read_bytes() == altered


@pytest.mark.parametrize("name", ["pairing", "baseline-2", "candidate-2"])
def test_reapproval_of_same_counts_cannot_replay_old_summary(pilot, capsysbinary, name):
    args = _args(pilot)
    summary = pilot["summary"]
    original = _run(capsysbinary, *args)
    summary.write_bytes(original)
    path = pilot[name]
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))
    _run(capsysbinary, *args, expected=2)  # Stale pin.
    _run(capsysbinary, *_args(pilot), "--verify", summary, expected=2)
    fresh = _run(capsysbinary, *_args(pilot))
    assert fresh == _encode(_expected(pilot)) and fresh != original


def test_conflicting_attempt_arguments_do_not_merge_or_switch_arms(pilot, capsysbinary):
    base, candidate = pilot["baseline-1"], pilot["candidate-4"]
    args = _args(pilot, [])
    for path, other, flag in (
        (base, candidate, "--baseline-attempt"), (candidate, base, "--candidate-attempt"),
    ):
        pair = (flag, path, _pin(path))
        _run(capsysbinary, *args, *pair, *pair, expected=2)
        _run(capsysbinary, *args, flag, path, _pin(other), expected=2)
        _run(capsysbinary, *args, flag, other, _pin(other), expected=2)


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_must_stand_alone(pilot, capsysbinary, flag):
    with pytest.raises(SystemExit) as exc:
        cli.main([COMMAND, flag])
    out, err = capsysbinary.readouterr()
    assert exc.value.code == 0 and not err
    for option in (PIN, "--baseline-plan", "--candidate-plan",
                   "--baseline-attempt", "--candidate-attempt", "--verify"):
        assert option.encode() in out
    _run(capsysbinary, flag, *_args(pilot), expected=2)
    _run(capsysbinary, *_args(pilot), flag, "PRIVATE_extra", expected=2)


def test_required_and_singleton_options_cannot_be_overridden(pilot, capsysbinary):
    args = _args(pilot)
    summary = pilot["summary"]
    summary.write_bytes(_encode(_expected(pilot)))
    _run(capsysbinary, *args[1:], expected=2)
    for option in (PIN, "--baseline-plan", "--candidate-plan"):
        index = args.index(option)
        _run(capsysbinary, *args[:index], *args[index + 2:], expected=2)
        _run(capsysbinary, *args, f"{option}={args[index + 1]}", expected=2)
        _run(capsysbinary, f"{option}=PRIVATE_wrong", *args, expected=2)
    _run(capsysbinary, *args, "--verify", summary, f"--verify={summary}", expected=2)
    _run(capsysbinary, *args, "--verify=PRIVATE_wrong", "--verify", summary, expected=2)


def test_argparse_redacts_private_values_and_rejects_abbreviations(pilot, capsysbinary):
    args = _args(pilot, [])
    path = pilot["baseline-1"]
    for extra in (
        ("--baseline-attempt", path), ("--candidate-attempt",),
        ("--candidate-attempt", path, "PRIVATE_bad_pin"), ("--verify",),
        ("--baseline-att", path, _pin(path)), ("--PRIVATE_unknown", _pin(path)),
        ("--PRIVATE_unknown=PRIVATE_value",), ("PRIVATE_extra",), ("-hPRIVATE_extra",),
        ("--followup-out", pilot["summary"]),
    ):
        _run(capsysbinary, *args, *extra, expected=2)
    assert not pilot["summary"].exists()


@pytest.mark.parametrize("arm", ["baseline", "candidate"])
def test_201st_attempt_is_rejected_before_file_access(pilot, capsysbinary, monkeypatch, arm):
    read = Mock(wraps=local_io.read_regular_file)
    monkeypatch.setattr(local_io, "read_regular_file", read)
    _run(capsysbinary, *_args(pilot, [(arm, 2)] * 201), expected=2)
    read.assert_not_called()


@pytest.mark.parametrize("name", SOURCES)
def test_missing_or_linked_file_is_not_silently_skipped(pilot, capsysbinary, name):
    args = _args(pilot)
    if name == "summary":
        pilot["summary"].write_bytes(_encode(_expected(pilot)))
        args.extend(["--verify", pilot["summary"]])
    path = pilot[name]
    alias = path.with_name("PRIVATE_link.json")
    index = args.index(path)
    args[index] = alias
    _run(capsysbinary, *args, expected=2)
    assert not alias.exists()
    alias.symlink_to(path)
    _run(capsysbinary, *args, expected=2)
    parent = path.with_name("PRIVATE_parent")
    parent.symlink_to(path.parent, target_is_directory=True)
    args[index] = parent / path.name
    _run(capsysbinary, *args, expected=2)


@pytest.mark.parametrize("name", SOURCES)
def test_invalid_file_fails_privately(pilot, capsysbinary, name):
    for raw in (b"", b"PRIVATE_invalid\xff", b'{"PRIVATE_unfinished":'):
        pilot[name].write_bytes(raw)
        # Refresh the embedded plan pin as well as the outer CLI pins.
        if name.endswith("-plan"):
            pairing = json.loads(pilot["pairing"].read_bytes())
            arm = name.removesuffix("-plan")
            pairing[f"{arm}_plan_sha256"] = _pin(pilot[name])
            pilot["pairing"].write_bytes(_encode(pairing))
        if name == "summary":
            _run(capsysbinary, *_args(pilot), "--verify", pilot[name], expected=2)
        else:
            _run(capsysbinary, *_args(pilot), expected=2)


def test_separate_file_limits_apply_before_analysis(tmp_path, capsysbinary, monkeypatch):
    pilot = _files(tmp_path.resolve(), pad=True)
    summary = pilot["summary"]
    summary.write_bytes(_run(capsysbinary, *_args(pilot)))
    # A stale summary or plan pin could mask an unbounded read.
    analyze = Mock(wraps=pilot_comparison.comparison_report)
    monkeypatch.setattr(pilot_comparison, "comparison_report", analyze)
    for name in SOURCES:
        path = pilot[name]
        original = path.read_bytes()
        limit = 32768 if name == "pairing" else 4096
        path.write_bytes(original.ljust(limit + 1))
        _run(capsysbinary, *_args(pilot), "--verify", summary, expected=2)
        analyze.assert_not_called()
        path.write_bytes(original)


def test_oversized_result_and_internal_error_are_private(pilot, capsysbinary, monkeypatch):
    # Include the final LF in the limit.
    oversized = {"padding": "x" * (4097 - len(_encode({"padding": ""})))}
    failure = RuntimeError(f"PRIVATE_detail: {pilot['pairing']} {_pin(pilot['pairing'])}")
    analyze = Mock(side_effect=[oversized, failure])
    monkeypatch.setattr(pilot_comparison, "comparison_report", analyze)
    _run(capsysbinary, *_args(pilot), expected=2)
    _run(capsysbinary, *_args(pilot), expected=2)
    assert analyze.call_count == 2


@pytest.mark.parametrize("name", SOURCES)
def test_changes_during_analysis_suppress_all_output(pilot, capsysbinary, monkeypatch, name):
    summary = pilot["summary"]
    summary.write_bytes(_encode(_expected(pilot)))
    path = pilot[name]
    changed = path.read_bytes()[:-1] + b" "  # Same length and JSON, different bytes.
    analyze = pilot_comparison.comparison_report

    def change_after_analysis(*args, **kwargs):
        result = analyze(*args, **kwargs)
        path.write_bytes(changed)
        return result

    monkeypatch.setattr(pilot_comparison, "comparison_report", change_after_analysis)
    _run(capsysbinary, *_args(pilot), "--verify", summary, expected=2)
    assert path.read_bytes() == changed
