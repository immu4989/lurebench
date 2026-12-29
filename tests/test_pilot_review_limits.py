"""Full-size synthetic pilot handoff and independent review admission limits."""

import json
import os

import pytest
from test_pilot_replication import PLAN, _attempt, _digest, _pinned, _raw

from lurebench import pilot_replication, pilot_review
from lurebench.cli import main
from lurebench.pilot_followup_io import publish_review


def _full_size(document):
    # Each legal padding tab costs two bytes inside the outer JSON string.
    raw = _raw(document).rjust(4096, b"\t")
    assert len(raw) == 4096
    return _pinned(raw)


@pytest.fixture(scope="module")
def maximum_review():
    plan, pin = _full_size(dict(PLAN, slots=200, target_seconds=100))
    slots = range(1, 201)
    originals = [_full_size(_attempt(i, plan=plan)) for i in slots]
    timed = [_full_size(_attempt(i, elapsed=i, plan=plan)) for i in slots]

    # Every supplement resolves an original clock, so the two rosters alone
    # give the expected before/after reports without using addendum logic.
    before = pilot_replication.replication_report(plan, pin, originals)
    after = pilot_replication.replication_report(plan, pin, timed)
    cutoff, cutoff_pin = _pinned(_raw(before))
    expected = _raw({
        "schema": "lure-pilot-addendum-v1",
        "cutoff_sha256": cutoff_pin,
        "cutoff": before,
        "supplemented": after,
        "times_supplied": 200,
        "late_returns": 0,
    })
    raw = pilot_review.make_review(
        plan, pin, originals[::-1], cutoff_raw=cutoff, cutoff_sha256=cutoff_pin,
        supplements=timed[::-1],
    )
    assert 3 * 1024**2 < len(raw) < 4_194_304
    doc = json.loads(raw)
    assert doc["plan"].encode() == plan
    assert doc["attempts"] == [row.decode() for row, _ in originals]
    assert doc["supplements"] == [row.decode() for row, _ in timed]
    assert doc["cutoff"].encode() == cutoff
    assert doc["report"].encode() == expected
    return raw, expected


def test_replay_all_200_originals_and_200_recovered_times(maximum_review):
    raw, expected = maximum_review
    report = pilot_review.replay_review(*_pinned(raw))
    assert _raw(report) == expected
    assert report["cutoff"]["possible_within_target"] == {"low": 0, "high": 200}
    assert report["supplemented"]["possible_within_target"] == {"low": 100, "high": 100}


@pytest.mark.skipif(os.name != "posix", reason="private pilot reviews require POSIX")
def test_one_command_replays_maximum_review_alone(maximum_review, tmp_path, capsysbinary):
    raw, expected = maximum_review
    directory = tmp_path.resolve() / "recipient"
    directory.mkdir(mode=0o700)
    path = str(directory / "review.json")
    publish_review(path, raw)
    assert main(["pilot-review", path, "--expected-sha256", _digest(raw)]) == 0
    assert capsysbinary.readouterr() == (expected, b"")


@pytest.mark.parametrize("supplement", [False, True], ids=["original", "supplement"])
@pytest.mark.parametrize("count,size", [(201, 4096), (1, 4097)])
def test_each_batch_keeps_its_own_count_and_byte_limits(supplement, count, size):
    plan, pin = _pinned(_raw(dict(PLAN, slots=200)))
    rows = [
        _pinned(_raw(_attempt(i, elapsed=i, plan=plan)).ljust(size))
        for i in range(1, count + 1)
    ]
    options = {}
    if supplement:
        cutoff, digest = _pinned(_raw(pilot_replication.replication_report(plan, pin, [])))
        options = dict(cutoff_raw=cutoff, cutoff_sha256=digest, supplements=rows)
    with pytest.raises(ValueError):
        pilot_review.make_review(plan, pin, [] if supplement else rows, **options)


def test_outer_limit_includes_final_lf_on_creation_and_replay(monkeypatch):
    assert pilot_review.MAX_REVIEW_BYTES == 4_194_304
    # A valid review cannot fill 4 MiB. Move the boundary around a valid
    # document so no schema, digest or member error can mask a missing check.
    plan = _pinned(_raw(PLAN))
    raw = pilot_review.make_review(*plan, [])
    monkeypatch.setattr(pilot_review, "MAX_REVIEW_BYTES", len(raw))
    assert pilot_review.make_review(*plan, []) == raw
    expected = pilot_replication.replication_report(*plan, [])
    assert pilot_review.replay_review(*_pinned(raw)) == expected
    monkeypatch.setattr(pilot_review, "MAX_REVIEW_BYTES", len(raw) - 1)
    with pytest.raises(ValueError):
        pilot_review.make_review(*plan, [])
    with pytest.raises(ValueError):
        pilot_review.replay_review(*_pinned(raw))


def test_oversized_review_rejected_before_json_decode_even_with_matching_pin(monkeypatch):
    def unexpected_decode(*args, **kwargs):
        pytest.fail("oversized review reached the JSON decoder")

    monkeypatch.setattr(pilot_replication, "loads_strict_json", unexpected_decode)
    raw = b"{}\n".rjust(4_194_305)
    with pytest.raises(ValueError):
        pilot_review.replay_review(*_pinned(raw))
