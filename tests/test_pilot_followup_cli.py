"""The coordinator's private slot lists must never replace or extend v1 stdout."""

import json
import os
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest
from test_pilot_replication_cli import COMMAND, PLAN, _args, _attempt, _pin, _raw, _run

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private follow-ups require POSIX modes")

OUT = "--followup-out"
CHECK = "--verify-followup"


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def _followup(summary, missing, untimed):
    return _canonical({
        "schema": "lure-pilot-followup-v1",
        "plan_sha256": summary["plan_sha256"],
        "evidence_sha256": summary["evidence_sha256"],
        "missing_slots": missing,
        "untimed_verified_slots": untimed,
    })


@pytest.fixture
def plan(tmp_path):
    root = tmp_path.resolve() / "PRIVATE_study"
    root.mkdir(mode=0o700)
    path = root / "PRIVATE_plan.json"
    path.write_bytes(_raw(dict(PLAN, slots=4)))
    path.chmod(0o600)
    return path


def test_private_export_and_reordered_replay_print_only_v1(plan, capsysbinary):
    plan.write_bytes(_raw(dict(PLAN, slots=12)))
    rows = {
        1: _attempt(plan, 1, "setup_failed"),
        2: _attempt(plan, 2),
        4: _attempt(plan, 4, elapsed=60),
        5: _attempt(plan, 5, "run_failed", 2),
        6: _attempt(plan, 6, "verification_failed"),
        7: _attempt(plan, 7, "stopped"),
        8: _attempt(plan, 8, elapsed=61),
        10: _attempt(plan, 10),
    }
    lines = "".join(f"{slot}:{_pin(path)}\n" for slot, path in rows.items())
    expected = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": _pin(plan),
        "evidence_sha256": sha256(lines.encode()).hexdigest(),
        "slots": 12,
        "target_seconds": 60,
        "reported": 8,
        "missing": 4,
        "outcomes": {
            "verified": 4, "setup_failed": 1, "run_failed": 1,
            "verification_failed": 1, "stopped": 1,
        },
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 2},
        "possible_verified": {"low": 4, "high": 8},
        "possible_within_target": {"low": 1, "high": 7},
    }
    public = _canonical(expected)
    private = _followup(expected, [3, 9, 11, 12], [2, 10])
    summary = plan.with_name("PRIVATE_summary.json")
    followup = plan.with_name("PRIVATE_followup.json")
    args = _args(plan, *rows.values())
    assert _run(capsysbinary, *args) == public
    summary.write_bytes(public)
    result = subprocess.run(
        [sys.executable, "-B", "-m", "lurebench.cli", COMMAND,
         *_args(plan, *reversed(rows.values())), "--verify", summary, OUT, followup],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=30,
    )
    assert (result.returncode, result.stderr, result.stdout) == (0, b"", public)
    assert followup.read_bytes() == private
    assert stat.S_IMODE(followup.stat().st_mode) == 0o600
    assert _run(capsysbinary, *args, CHECK, followup) == public
    assert _run(capsysbinary, *args, f"{CHECK}={followup}", "--verify", summary) == public
    assert (summary.read_bytes(), followup.read_bytes()) == (public, private)


@pytest.mark.parametrize("slots", [1, 200])
def test_nothing_to_chase_or_no_returns(plan, capsysbinary, slots):
    plan.write_bytes(_raw(dict(PLAN, slots=slots)))
    attempts = [_attempt(plan, 1, elapsed=1)] if slots == 1 else []
    missing = [] if attempts else list(range(1, 201))
    args = _args(plan, *attempts)
    followup = plan.with_name("PRIVATE_followup.json")
    public = _run(capsysbinary, *args)
    assert _run(capsysbinary, *args, f"{OUT}={followup}") == public
    assert followup.read_bytes() == _followup(json.loads(public), missing, [])
    assert followup.stat().st_size <= 4096
    assert _run(capsysbinary, *args, CHECK, followup) == public


def test_empty_roster_cannot_replay_under_another_plan(plan, capsysbinary):
    followup = plan.with_name("PRIVATE_followup.json")
    first = json.loads(_run(capsysbinary, *_args(plan), OUT, followup))
    saved = followup.read_bytes()
    plan.write_bytes(_raw(dict(PLAN, slots=4, study_id="b" * 32)))
    args = _args(plan)
    second = json.loads(_run(capsysbinary, *args))
    assert first["plan_sha256"] != second["plan_sha256"]
    assert second == dict(first, plan_sha256=_pin(plan))
    _run(capsysbinary, *args, CHECK, followup, expected=2)
    assert followup.read_bytes() == saved


@pytest.fixture
def handoff(plan, capsysbinary):
    """Build a valid replay reference without relying on the new writer."""
    attempts = (_attempt(plan, 1), _attempt(plan, 2, elapsed=60), _attempt(plan, 3, "run_failed"))
    summary = plan.with_name("PRIVATE_summary.json")
    followup = plan.with_name("PRIVATE_followup.json")
    args = _args(plan, *attempts)
    public = _run(capsysbinary, *args)
    summary.write_bytes(public)
    followup.write_bytes(_followup(json.loads(public), [4], [1]))
    for path in (*attempts, summary, followup):
        path.chmod(0o600)
    assert _run(capsysbinary, *args, CHECK, followup) == public
    return attempts, summary, followup


@pytest.mark.parametrize(
    "change, missing, untimed",
    [
        ("omit-failure", [3, 4], [1]),
        ("resolve-time", [4], []),
        ("cross-target", [4], [1]),
        ("move-failure", [3], [1]),
        ("swap-times", [4], [2]),
        ("move-untimed", [1], [4]),
        ("reformat", [4], [1]),
    ],
)
def test_replay_checks_membership_and_exact_evidence(
    plan, handoff, capsysbinary, change, missing, untimed,
):
    attempts, summary, followup = handoff
    old = json.loads(summary.read_bytes())
    saved = followup.read_bytes()
    if change == "omit-failure":
        attempts = attempts[:2]
    elif change == "resolve-time":
        _attempt(plan, 1, elapsed=61)
    elif change == "cross-target":
        _attempt(plan, 2, elapsed=61)
    elif change == "move-failure":
        attempts = (*attempts[:2], _attempt(plan, 4, "run_failed"))
    elif change == "swap-times":
        _attempt(plan, 1, elapsed=60)
        _attempt(plan, 2)
    elif change == "move-untimed":
        # Change only the slot, retaining the original verified manifest.
        moved = _attempt(plan, 4, manifest_sha256=f"{1:064x}")
        attempts = (moved, *attempts[1:])
    elif change == "reformat":
        attempts[2].write_bytes(attempts[2].read_bytes() + b" ")

    # Approve the new bytes. Only the saved follow-up can reject this replay.
    args = _args(plan, *attempts)
    _run(capsysbinary, *args, CHECK, followup, expected=2)
    assert followup.read_bytes() == saved
    fresh = plan.with_name("PRIVATE_fresh.json")
    public = _run(capsysbinary, *args)
    assert _run(capsysbinary, *args, OUT, fresh) == public
    current = json.loads(public)
    assert fresh.read_bytes() == _followup(current, missing, untimed)
    assert current["evidence_sha256"] != old["evidence_sha256"]
    if change in ("move-failure", "swap-times", "move-untimed", "reformat"):
        assert current == dict(old, evidence_sha256=current["evidence_sha256"])


@pytest.mark.parametrize(
    "alter",
    [
        pytest.param(lambda raw: raw.rstrip(b"\n"), id="no-lf"),
        pytest.param(lambda raw: raw[:-1] + b"\r\n", id="crlf"),
        pytest.param(lambda raw: b" " + raw, id="whitespace"),
        pytest.param(lambda raw: raw + b"PRIVATE_trailer", id="trailing-data"),
        pytest.param(lambda raw: raw.replace(b"[4]", b"[3]"), id="wrong-missing"),
        pytest.param(lambda raw: raw.replace(b"[1]", b"[2]"), id="wrong-untimed"),
        pytest.param(lambda raw: raw.ljust(4097), id="oversize"),
    ],
)
def test_exact_private_bytes_required_even_with_valid_summary(plan, handoff, capsysbinary, alter):
    attempts, summary, followup = handoff
    changed = alter(followup.read_bytes())
    followup.write_bytes(changed)
    _run(capsysbinary, *_args(plan, *attempts), "--verify", summary, CHECK, followup, expected=2)
    assert followup.read_bytes() == changed


def test_invalid_summary_blocks_both_export_and_replay(plan, handoff, capsysbinary):
    attempts, summary, followup = handoff
    saved = followup.read_bytes()
    summary.write_bytes(summary.read_bytes() + b" ")
    output = plan.with_name("PRIVATE_new.json")
    args = [*_args(plan, *attempts), "--verify", summary]
    _run(capsysbinary, *args, OUT, output, expected=2)
    _run(capsysbinary, *args, CHECK, followup, expected=2)
    assert not output.exists()
    assert followup.read_bytes() == saved


def test_private_options_are_unique_complete_and_mutually_exclusive(plan, handoff, capsysbinary):
    attempts, summary, followup = handoff
    args = _args(plan, *attempts)
    output = plan.with_name("PRIVATE_new.json")
    other = plan.with_name("PRIVATE_other.json")
    saved = followup.read_bytes()
    for extra in (
        (OUT,),
        (CHECK,),
        (f"{OUT}=",),
        (f"{CHECK}=",),
        ("--followup-o", output),
        ("--verify-f", followup),
        (OUT, output, f"{OUT}={output}"),
        (f"{OUT}={output}", OUT, other),
        (CHECK, followup, f"{CHECK}={followup}"),
        (OUT, output, CHECK, followup),
        (f"{CHECK}={followup}", "--verify", summary, f"{OUT}={output}"),
        ("--verify", summary, OUT, output, f"--verify={summary}"),
        (OUT, output, "--help"),
        (CHECK, followup, "PRIVATE_extra"),
        (CHECK, output),
    ):
        _run(capsysbinary, *args, *extra, expected=2)
        assert not output.exists() and not other.exists()
        assert followup.read_bytes() == saved


def test_followup_cannot_overwrite_or_stand_in_for_an_input(plan, handoff, capsysbinary):
    attempts, summary, followup = handoff
    args = _args(plan, *attempts)
    originals = {p: p.read_bytes() for p in (plan, *attempts, summary, followup)}
    for path in (plan, attempts[0], summary, followup):
        _run(capsysbinary, *args, "--verify", summary, OUT, path, expected=2)
    for path in (plan, attempts[0], summary):
        _run(capsysbinary, *args, "--verify", summary, CHECK, path, expected=2)
    _run(capsysbinary, *args, "--verify", followup, CHECK, followup, expected=2)
    assert {p: p.read_bytes() for p in originals} == originals


def test_bad_inputs_never_create_a_partial_followup_or_print_a_summary(plan, handoff, capsysbinary):
    attempts, _, followup = handoff
    output = plan.with_name("PRIVATE_new.json")
    saved = followup.read_bytes()
    args = _args(plan, *attempts)
    duplicate = _attempt(plan, 1, "stopped", name="duplicate")
    invalid = _attempt(plan, 4, elapsed=True)
    for bad in (
        [*args[:2], "0" * 64, *args[3:]],
        [*args[:-1], "0" * 64],
        _args(plan, *attempts, attempts[0]),
        _args(plan, *attempts, duplicate),
        _args(plan, *attempts, invalid),
    ):
        _run(capsysbinary, *bad, OUT, output, expected=2)
        _run(capsysbinary, *bad, CHECK, followup, expected=2)
        assert not output.exists()
        assert followup.read_bytes() == saved
