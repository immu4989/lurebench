"""Recipient-side reconciliation against a separately pinned synthetic register."""

import json
import os
import sys
from unittest.mock import Mock

import pytest
import test_pilot_review as source
from test_pilot_replication_cli import PIN, _pin, _raw
from test_pilot_review_cli import REPLAY, _canonical, _process, _reject

from lurebench import cli, pilot_followup_io

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private reviews require POSIX modes")


def _row(slot, text):
    return {"slot": slot, "attempt_sha256": source._digest(text)}


def _files(tmp_path, addendum=True):
    review = tmp_path.resolve() / "PRIVATE_recipient" / "PRIVATE_review.json"
    intake = tmp_path.resolve() / "PRIVATE_desk" / "PRIVATE_intake.json"
    for path in (review, intake):
        path.parent.mkdir(mode=0o700)
        path.touch(mode=0o600)
    # Record sources before assembly, in desk order, including the original failure.
    intake.write_bytes(_raw({
        "schema": "lure-pilot-intake-v1", "plan_sha256": source._digest(source.PLAN),
        "attempts": [_row(10, source.FAILED), _row(2, source.UNTIMED)],
        "supplements": [_row(11, source.LATE), _row(2, source.TIMED)] if addendum else [],
    }))
    doc = source._addendum() if addendum else source.ORDINARY
    review.write_bytes(_canonical(doc))
    return review, intake, doc["report"].encode()


def _args(review, intake):
    return str(review), PIN, _pin(review), "--intake", str(intake), _pin(intake)


@pytest.mark.parametrize("addendum", [False, True], ids=["ordinary", "addendum"])
def test_reconcile_prints_only_the_exact_check_and_writes_nothing(tmp_path, addendum):
    review, intake, report = _files(tmp_path, addendum)
    expected = _canonical({
        "schema": "lure-pilot-intake-check-v1", "matched": True,
        "attempts": 2, "supplements": 2 if addendum else 0, "report": json.loads(report),
    })
    before = {p: p.stat().st_ctime_ns for p in (review, intake, review.parent, intake.parent)}
    result = _process(REPLAY, *_args(review, intake))
    assert (result.returncode, result.stdout, result.stderr) == (0, expected, b"")
    assert {p: p.stat().st_ctime_ns for p in before} == before


def test_default_still_replays_only_the_original_report(tmp_path):
    review, _, report = _files(tmp_path)
    result = _process(REPLAY, review, PIN, _pin(review))
    assert (result.returncode, result.stdout, result.stderr) == (0, report, b"")


@pytest.mark.parametrize("fault", ["wrong-phase", "missing-row", "withheld-failure", "private-key"])
def test_fresh_register_pin_cannot_hide_a_mismatch(tmp_path, capsysbinary, fault):
    review, intake, _ = _files(tmp_path)
    desk = json.loads(intake.read_bytes())
    original, extra = desk["attempts"], desk["supplements"]
    if fault == "wrong-phase":
        original[1], extra[1] = extra[1], original[1]  # Same slot and counts.
    elif fault == "missing-row":
        original.pop(0)
    elif fault == "withheld-failure":
        # The desk logged a failure the coordinator never included.
        original.append(_row(7, source._attempt(7, 1, None)))
    else:
        desk["PRIVATE_field"] = "PRIVATE_value"
    intake.write_bytes(_raw(desk))
    _reject(capsysbinary, *_args(review, intake))


def test_requires_both_pins_and_only_one_intake_pair(tmp_path, capsysbinary):
    review, intake, _ = _files(tmp_path)
    args = _args(review, intake)
    _reject(capsysbinary, *args, "--intake", intake, _pin(intake))
    _reject(capsysbinary, *args[:-1])
    _reject(capsysbinary, *args[:-1], _pin(review))
    _reject(capsysbinary, review, PIN, _pin(intake), "--intake", intake, _pin(intake))


@pytest.mark.parametrize("target", ["review", "intake"])
@pytest.mark.parametrize("parent", [False, True], ids=["file", "parent"])
def test_each_input_must_be_private(tmp_path, capsysbinary, target, parent):
    review, intake, _ = _files(tmp_path)
    path = review if target == "review" else intake
    (path.parent if parent else path).chmod(0o750 if parent else 0o640)
    _reject(capsysbinary, *_args(review, intake))


@pytest.mark.parametrize("reader", ["read_review", "read_intake"])
def test_change_between_reads_suppresses_output(tmp_path, capsysbinary, monkeypatch, reader):
    review, intake, _ = _files(tmp_path)
    read = getattr(pilot_followup_io, reader)
    target = review if reader == "read_review" else intake

    def change_after_read(name):
        raw = read(name)
        if raw.endswith(b"\n"):
            target.write_bytes(raw[:-1] + b" ")
        return raw

    spy = Mock(side_effect=change_after_read)
    monkeypatch.setattr(pilot_followup_io, reader, spy)
    _reject(capsysbinary, *_args(review, intake))
    assert spy.call_count == 2


def test_failed_output_is_private_and_never_success(tmp_path, capsysbinary, monkeypatch):
    review, intake, _ = _files(tmp_path)
    write = Mock(side_effect=BrokenPipeError(f"PRIVATE_pipe {intake} {_pin(intake)}"))
    with monkeypatch.context() as patch:
        patch.setattr(sys.stdout.buffer, "write", write)
        assert cli.main([REPLAY, *_args(review, intake)]) == 2
    write.assert_called_once()
    assert capsysbinary.readouterr() == (b"", b"! Cannot write pilot summary.\n")
