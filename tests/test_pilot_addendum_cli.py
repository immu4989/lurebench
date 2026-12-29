"""Keep a pinned pilot cutoff reproducible when late evidence arrives."""

import json
import os
from unittest.mock import Mock

import pytest
from test_pilot_replication_cli import PIN, PLAN, _args, _attempt, _pin, _raw, _run

from lurebench import local_io, pilot_replication


@pytest.fixture
def study(tmp_path, capsysbinary):
    plan = tmp_path.resolve() / "PRIVATE_plan.json"
    plan.write_bytes(_raw(dict(PLAN, slots=5, target_seconds=120)))
    original = (
        _attempt(plan, 1, elapsed=120), _attempt(plan, 2),
        _attempt(plan, 3, "setup_failed"), _attempt(plan, 4, "stopped"),
    )
    cutoff = plan.with_name("PRIVATE_cutoff.json")
    cutoff.write_bytes(_run(capsysbinary, *_args(plan, *original)))
    timed = _attempt(plan, 2, elapsed=121, name="timed")
    late = _attempt(plan, 5, "run_failed")
    return plan, original, cutoff, timed, late


def _addendum(plan, original, cutoff, *supplements):
    args = [*_args(plan, *original), "--cutoff", cutoff, _pin(cutoff)]
    for path in supplements:
        args.extend(["--supplement", path, _pin(path)])
    return args


def test_canonical_addendum_and_reordered_replay(study, capsysbinary):
    plan, original, cutoff, timed, late = study
    before = json.loads(cutoff.read_bytes())
    completed = (original[0], timed, *original[2:], late)
    after = json.loads(_run(capsysbinary, *_args(plan, *completed)))
    assert before["possible_verified"] == {"low": 2, "high": 3}
    assert before["possible_within_target"] == {"low": 1, "high": 3}
    assert after["possible_verified"] == {"low": 2, "high": 2}
    assert after["possible_within_target"] == {"low": 1, "high": 1}
    expected = {
        "schema": "lure-pilot-addendum-v1", "cutoff_sha256": _pin(cutoff),
        "cutoff": before, "supplemented": after, "late_returns": 1, "times_supplied": 1,
    }
    raw = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    assert _run(capsysbinary, *_addendum(*study)) == raw
    saved = plan.with_name("PRIVATE_addendum.json")
    saved.write_bytes(raw)
    replay = _addendum(plan, reversed(original), cutoff, late, timed)
    assert _run(capsysbinary, *replay, "--verify", saved) == raw
    assert _run(capsysbinary, *_args(plan, *original), "--verify", cutoff) == cutoff.read_bytes()


def test_single_late_return_without_original_attempts(study, capsysbinary):
    plan, _, cutoff, _, late = study
    cutoff.write_bytes(_run(capsysbinary, *_args(plan)))
    result = json.loads(_run(capsysbinary, *_addendum(plan, (), cutoff, late)))
    assert (result["late_returns"], result["times_supplied"]) == (1, 0)
    assert result["supplemented"]["missing"] == 4


def test_verify_rejects_noncanonical_or_stale_addendum(study, capsysbinary):
    plan, _, cutoff, _, late = study
    saved = plan.with_name("PRIVATE_addendum.json")
    args = _addendum(*study)
    raw = _run(capsysbinary, *args)
    saved.write_bytes(raw[:-1])
    _run(capsysbinary, *args, "--verify", saved, expected=2)
    assert saved.read_bytes() == raw[:-1]
    _run(capsysbinary, *args, "--verify", cutoff, expected=2)
    saved.write_bytes(raw)
    late.write_bytes(late.read_bytes() + b" ")
    _run(capsysbinary, *args, expected=2)  # Stale supplement pin.
    assert _run(capsysbinary, *_addendum(*study)) != raw
    _run(capsysbinary, *_addendum(*study), "--verify", saved, expected=2)
    assert saved.read_bytes() == raw


def test_fresh_pins_do_not_replace_exact_cutoff_replay(study, capsysbinary):
    _, original, cutoff, *_ = study
    raw = cutoff.read_bytes()
    cutoff.write_bytes(raw[:-1] + b"\r\n")
    _run(capsysbinary, *_addendum(*study), expected=2)
    cutoff.write_bytes(raw)
    # Same counts, but the reapproved original no longer reproduces the cutoff.
    original[2].write_bytes(original[2].read_bytes() + b" ")
    _run(capsysbinary, *_addendum(*study), expected=2)


def test_invalid_pairs_and_duplicates_fail_privately(study, capsysbinary):
    plan, original, cutoff, timed, _ = study
    base = _args(plan, *original)
    cut = ("--cutoff", cutoff, _pin(cutoff))
    extra = ("--supplement", timed, _pin(timed))
    saved = plan.with_name("PRIVATE_addendum.json")
    saved.write_bytes(_run(capsysbinary, *base, *cut, *extra))
    for invalid in (
        cut, extra, ("--cutoff", cutoff, *extra), (*cut, "--supplement", timed),
        ("--cutoff", cutoff, _pin(timed), *extra), (*cut, "--supplement", timed, "PRIVATE_bad"),
        (*cut, *extra, "PRIVATE_trailing"), (*cut, *extra, "--help"),
        (*cut, *extra, *cut), (*cut, *extra, *extra), (*cut, *extra, f"{PIN}={_pin(plan)}"),
        (*cut, *extra, "--verify", saved, f"--verify={saved}"),
    ):
        _run(capsysbinary, *base, *invalid, expected=2)


@pytest.mark.skipif(os.name != "posix", reason="private follow-ups require POSIX modes")
def test_addendum_excludes_both_followup_modes(study, capsysbinary):
    plan, original, *_ = study
    private = plan.with_name("PRIVATE_followup.json")
    new = plan.with_name("PRIVATE_new.json")
    _run(capsysbinary, *_args(plan, *original), "--followup-out", private)
    saved = private.read_bytes()
    _run(capsysbinary, *_addendum(*study), "--followup-out", new, expected=2)
    _run(capsysbinary, *_addendum(*study), "--verify-followup", private, expected=2)
    assert not new.exists() and private.read_bytes() == saved


@pytest.mark.parametrize("source", ["cutoff", "supplement"])
def test_invalid_pinned_bytes_are_private(study, capsysbinary, source):
    _, _, cutoff, timed, _ = study
    path = cutoff if source == "cutoff" else timed
    path.write_bytes(b'{"PRIVATE_field":"PRIVATE_value"}')
    _run(capsysbinary, *_addendum(*study), expected=2)


def test_internal_errors_are_private(study, capsysbinary, monkeypatch):
    _, _, cutoff, *_ = study
    failure = RuntimeError(f"PRIVATE_detail: {cutoff} {_pin(cutoff)}")
    analyze = Mock(side_effect=failure)
    monkeypatch.setattr(pilot_replication, "addendum_report", analyze)
    _run(capsysbinary, *_addendum(*study), expected=2)
    analyze.assert_called_once()


@pytest.mark.parametrize("source", ["plan", "attempt", "cutoff", "timed", "late", "verify"])
def test_change_during_read_suppresses_addendum(study, capsysbinary, monkeypatch, source):
    plan, original, cutoff, timed, late = study
    saved = plan.with_name("PRIVATE_addendum.json")
    args = _addendum(*study)
    saved.write_bytes(_run(capsysbinary, *args))
    target = {"plan": plan, "attempt": original[1], "cutoff": cutoff,
              "timed": timed, "late": late, "verify": saved}[source]
    changed = target.read_bytes()[:-1] + b" "  # Same size and JSON, different bytes.
    read = local_io.read_regular_file

    def change_on_read(path, **kwargs):
        raw = read(path, **kwargs)
        if path == target and raw != changed:
            target.write_bytes(changed)
        return raw

    monkeypatch.setattr(local_io, "read_regular_file", change_on_read)
    _run(capsysbinary, *args, "--verify", saved, expected=2)
    assert target.read_bytes() == changed
