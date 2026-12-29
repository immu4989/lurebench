"""A private pilot review should replay alone, exposing only the original report."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from test_pilot_addendum_cli import _addendum
from test_pilot_replication_cli import COMMAND, PIN, PLAN, _args, _attempt, _pin, _raw, _run

from lurebench import cli, local_io, pilot_followup_io

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private reviews require POSIX modes")

REPLAY = "pilot-review"
OUT = "--review-out"


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode() + b"\n"


@pytest.fixture
def study(tmp_path, capsysbinary):
    root = tmp_path.resolve() / "PRIVATE_sources"
    root.mkdir(mode=0o700)
    plan = root / "PRIVATE_plan.json"
    plan.write_bytes(_raw(dict(PLAN, slots=12)))
    attempts = (_attempt(plan, 2), _attempt(plan, 10, "setup_failed", 5))
    cutoff = root / "PRIVATE_cutoff.json"
    cutoff.write_bytes(_run(capsysbinary, *_args(plan, *attempts)))
    timed = _attempt(plan, 2, elapsed=61, name="timed")
    late = _attempt(plan, 11, "run_failed")
    return plan, attempts, cutoff, timed, late


def _process(*args):
    return subprocess.run(
        [sys.executable, "-B", "-m", "lurebench.cli", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        timeout=30,
    )


def _reject(capsysbinary, *args):
    try:
        status = cli.main([REPLAY, *map(str, args)])
    except SystemExit as exc:
        status = exc.code
    out, err = capsysbinary.readouterr()
    assert status == 2 and out == b"" and err.strip()
    assert not re.search(rb"[a-fA-F0-9]{32}", err)
    for marker in (b"PRIVATE_", b"Traceback", b"study_id", b"manifest_sha256", b"setup_failed"):
        assert marker not in err


@pytest.mark.parametrize("addendum", [False, True], ids=["ordinary", "addendum"])
@pytest.mark.parametrize("verify", [False, True], ids=["export", "verify-export"])
def test_export_then_replay_renamed_review_without_sources(study, capsysbinary, addendum, verify):
    plan, attempts, cutoff, timed, late = study
    if addendum:
        public = _run(capsysbinary, *_addendum(*study))
        args = _addendum(plan, reversed(attempts), cutoff, late, timed)
        report = json.loads(public)
        assert report["late_returns"] == report["times_supplied"] == 1
        assert report["cutoff"] == json.loads(cutoff.read_bytes())
        assert report["supplemented"]["missing"] == 9
    else:
        public = cutoff.read_bytes()
        args = _args(plan, *reversed(attempts))
        assert json.loads(public)["missing"] == 10
    for private in (PLAN["study_id"].encode(), f"{2:064x}".encode(), b"manifest_sha256", b'"slot"'):
        assert private not in public
    review = plan.with_name("PRIVATE_review.json")
    if verify:
        saved = plan.with_name("PRIVATE_report.json")
        saved.write_bytes(public)
        args.extend([f"{OUT}={review}", "--verify", saved])
    else:
        args.extend([OUT, review])
    # Preserve even CRLF and spacing inside the originals, in numeric slot order.
    expected = _canonical({
        "schema": "lure-pilot-review-v1",
        "plan": plan.read_bytes().decode(),
        "attempts": [p.read_bytes().decode() for p in attempts],
        "cutoff": cutoff.read_bytes().decode() if addendum else None,
        "supplements": [p.read_bytes().decode() for p in (timed, late)] if addendum else [],
        "report": public.decode(),
    })
    result = _process(COMMAND, *args)
    assert (result.returncode, result.stderr, result.stdout) == (0, b"", public)
    assert review.read_bytes() == expected
    pin = _pin(review)
    recipient = plan.parent.parent / "PRIVATE_recipient"
    recipient.mkdir(mode=0o700)
    moved = review.rename(recipient / "PRIVATE_renamed.json")
    plan.parent.rename(recipient.parent / "PRIVATE_offline")
    assert not plan.parent.exists()
    replay = _process(REPLAY, moved, PIN, pin)
    assert (replay.returncode, replay.stderr, replay.stdout) == (0, b"", public)
    assert list(recipient.iterdir()) == [moved]
    assert moved.read_bytes() == expected


def test_review_out_is_unique_and_excludes_both_followup_modes(study, capsysbinary):
    plan, attempts, cutoff, timed, _ = study
    args = _args(plan, *attempts)
    followup = plan.with_name("PRIVATE_followup.json")
    output = plan.with_name("PRIVATE_new.json")
    other = plan.with_name("PRIVATE_other.json")
    _run(capsysbinary, *args, "--followup-out", followup)
    saved = followup.read_bytes()
    for extra in (
        (OUT,),
        (f"{OUT}=",),
        ("--review-o", output),
        (OUT, output, f"{OUT}={output}"),
        (f"{OUT}={output}", OUT, other),
        (OUT, output, "--followup-out", other),
        ("--verify-followup", followup, "--verify", cutoff, f"{OUT}={output}"),
        (OUT, output, "--cutoff", cutoff, _pin(cutoff)),
        ("--supplement", timed, _pin(timed), OUT, output),
        (OUT, output, "--help"),
        (OUT, output, "PRIVATE_extra"),
    ):
        _run(capsysbinary, *args, *extra, expected=2)
        assert not output.exists() and not other.exists()
        assert followup.read_bytes() == saved


@pytest.mark.parametrize("addendum", [False, True], ids=["ordinary", "addendum"])
def test_failed_checks_never_publish_a_review(study, capsysbinary, addendum):
    plan, attempts, *_ = study
    args = _addendum(*study) if addendum else _args(plan, *attempts)
    output = plan.with_name("PRIVATE_new.json")
    saved = plan.with_name("PRIVATE_saved.json")
    public = _run(capsysbinary, *args)
    saved.write_bytes(public[:-1])
    _run(capsysbinary, *args, "--verify", saved, OUT, output, expected=2)
    assert not output.exists() and saved.read_bytes() == public[:-1]
    # A stale attempt or supplement pin must fail even without --verify.
    _run(capsysbinary, *args[:-1], _pin(plan), OUT, output, expected=2)
    assert not output.exists()
    _run(capsysbinary, *args, OUT, saved, expected=2)
    assert saved.read_bytes() == public[:-1]


@pytest.fixture
def review(study, capsysbinary):
    path = study[0].with_name("PRIVATE_review.json")
    public = _run(capsysbinary, *_addendum(*study), OUT, path)
    assert cli.main([REPLAY, str(path), f"{PIN}={_pin(path)}"]) == 0
    assert capsysbinary.readouterr() == (public, b"")
    return path


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_only_standalone_help_is_allowed(capsysbinary, flag):
    with pytest.raises(SystemExit) as exc:
        cli.main([REPLAY, flag])
    assert exc.value.code == 0
    out, err = capsysbinary.readouterr()
    assert not err and PIN.encode() in out
    _reject(capsysbinary, flag, "PRIVATE_review.json")
    _reject(capsysbinary, "PRIVATE_review.json", PIN, "PRIVATE_pin", flag)


def test_replay_requires_one_review_and_one_full_lowercase_pin(review, study, capsysbinary):
    plan, attempts, cutoff, timed, _ = study
    raw = review.read_bytes()
    pin = _pin(review)
    args = (review, PIN, pin)
    output = review.with_name("PRIVATE_new.json")
    for invalid in (
        (), (PIN, pin), (output, PIN, pin), (review,), (review, PIN), (review, PIN, "PRIVATE_pin"),
        (review, PIN, pin.upper()), (review, PIN, pin[:-1]), (review, PIN, _pin(cutoff)),
        (review, "--expected-sha", pin), (*args, f"{PIN}={pin}"),
        (f"{PIN}=PRIVATE_bad", *args), (*args, review), (*args, "PRIVATE_extra"),
        (*args, "--PRIVATE_unknown=PRIVATE_value"), (*args, "--verify", cutoff),
        (*args, "--attempt", attempts[0], _pin(attempts[0])),
        (*args, "--cutoff", cutoff, _pin(cutoff), "--supplement", timed, _pin(timed)),
        (*args, OUT, output), (*args, "--followup-out", output),
        (*args, "--verify-followup", plan),
    ):
        _reject(capsysbinary, *invalid)
        assert not output.exists() and review.read_bytes() == raw


def test_old_pin_rejects_a_valid_replacement_with_identical_counts(review, study, capsysbinary):
    old_pin = _pin(review)
    before = json.loads(_run(capsysbinary, *_addendum(*study)))
    late = study[-1]
    late.write_bytes(late.read_bytes().replace(b"\r\n", b"\n"))
    replacement = review.with_name("PRIVATE_replacement.json")
    public = _run(capsysbinary, *_addendum(*study), OUT, replacement)
    after = json.loads(public)
    old_evidence = before["supplemented"].pop("evidence_sha256")
    assert after["supplemented"].pop("evidence_sha256") != old_evidence
    assert before == after
    _reject(capsysbinary, replacement, PIN, old_pin)
    assert cli.main([REPLAY, str(replacement), PIN, _pin(replacement)]) == 0
    assert capsysbinary.readouterr() == (public, b"")


def test_fresh_pin_cannot_hide_inconsistent_or_noncanonical_bytes(review, capsysbinary):
    raw = review.read_bytes()
    original_pin = _pin(review)
    for key in ("attempts", "supplements", "cutoff", "report"):
        doc = json.loads(raw)
        if key in ("attempts", "supplements"):
            # Same failure and totals, but the original evidence bytes changed.
            doc[key][1] = doc[key][1].replace("\r\n", "\n")
        else:
            doc[key] = doc[key].removesuffix("\n")
        changed = _canonical(doc)
        assert changed != raw
        review.write_bytes(changed)
        _reject(capsysbinary, review, PIN, _pin(review))
        assert review.read_bytes() == changed
    for changed in (raw[:-1], raw + b" ", b'{"PRIVATE_field":"PRIVATE_value"}'):
        review.write_bytes(changed)
        _reject(capsysbinary, review, PIN, original_pin)
        _reject(capsysbinary, review, PIN, _pin(review))
        assert review.read_bytes() == changed


@pytest.mark.parametrize("source", ["plan", "attempt", "cutoff", "timed", "late", "verify"])
def test_change_between_source_reads_suppresses_export(study, capsysbinary, monkeypatch, source):
    plan, attempts, cutoff, timed, late = study
    args = _addendum(*study)
    saved = plan.with_name("PRIVATE_saved.json")
    saved.write_bytes(_run(capsysbinary, *args))
    output = plan.with_name("PRIVATE_review.json")
    target = {"plan": plan, "attempt": attempts[1], "cutoff": cutoff,
              "timed": timed, "late": late, "verify": saved}[source]
    changed = target.read_bytes()[:-1] + b" "
    read = local_io.read_regular_file

    def change_after_read(path, **kwargs):
        raw = read(path, **kwargs)
        if path == target and raw != changed:
            target.write_bytes(changed)
        return raw

    monkeypatch.setattr(local_io, "read_regular_file", change_after_read)
    _run(capsysbinary, *args, "--verify", saved, OUT, output, expected=2)
    assert target.read_bytes() == changed and not output.exists()


def test_change_between_review_reads_suppresses_replay(review, capsysbinary, monkeypatch):
    pin = _pin(review)
    changed = review.read_bytes()[:-1] + b" "
    read = pilot_followup_io.read_review

    def change_after_read(name):
        raw = read(name)
        if raw != changed:
            review.write_bytes(changed)
        return raw

    monkeypatch.setattr(pilot_followup_io, "read_review", change_after_read)
    _reject(capsysbinary, review, PIN, pin)
    assert review.read_bytes() == changed
