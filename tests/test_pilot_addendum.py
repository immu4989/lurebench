"""Synthetic late returns may resolve uncertainty, never rewrite the cutoff."""

import json
from hashlib import sha256

import pytest

from lurebench import pilot_replication as pilot


def _wire(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _pin(raw):
    return raw, sha256(raw).hexdigest()


PLAN = _pin(_wire({
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "ab" * 16,
    "slots": 5,
    "target_seconds": 120,
}))


def _attempt(slot, seconds=None, outcome="verified", **changes):
    return _pin(_wire({
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PLAN[1],
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": seconds,
        "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
        **changes,
    }))


@pytest.fixture
def originals():
    return [
        _attempt(1, 120), _attempt(2),
        _attempt(3, outcome="setup_failed"), _attempt(4, outcome="stopped"),
    ]


@pytest.fixture
def cutoff(originals):
    return _pin(_wire(pilot.replication_report(*PLAN, originals)))


def test_replay_preserves_cutoff_and_exports_only_the_two_aggregates(originals, cutoff, capsys):
    # Attempt bytes need not be canonical. Retain their actual pins in the new evidence.
    recovered = _pin(b" " + _attempt(2, 121)[0])
    failed = _attempt(5, outcome="run_failed")
    completed = [originals[0], recovered, *originals[2:], failed]
    before = json.loads(cutoff[0])
    after = pilot.replication_report(*PLAN, completed)
    assert before["possible_verified"] == {"low": 2, "high": 3}
    assert before["possible_within_target"] == {"low": 1, "high": 3}
    assert after["possible_verified"] == {"low": 2, "high": 2}
    assert after["possible_within_target"] == {"low": 1, "high": 1}
    expected = {
        "schema": "lure-pilot-addendum-v1",
        "cutoff_sha256": cutoff[1],
        "cutoff": before,
        "supplemented": after,
        "late_returns": 1,
        "times_supplied": 1,
    }
    for rows, updates in [(originals, [failed, recovered]), (originals[::-1], [recovered, failed])]:
        result = pilot.addendum_report(*PLAN, rows, *cutoff, updates)
        assert type(result) is dict
        # Exact JSON also catches extra private fields and boolean or float counts.
        assert _wire(result) == _wire(expected)
    assert _wire(pilot.replication_report(*PLAN, originals)) == cutoff[0]
    assert capsys.readouterr() == ("", "")


def test_first_returns_are_not_recovered_times_even_when_timed():
    empty = _pin(_wire(pilot.replication_report(*PLAN, [])))
    updates = [_attempt(5, 120), _attempt(2), _attempt(3, 1, "stopped")]
    result = pilot.addendum_report(*PLAN, [], *empty, updates)
    assert (result["late_returns"], result["times_supplied"]) == (3, 0)
    assert result["supplemented"] == pilot.replication_report(*PLAN, updates)
    assert result["supplemented"]["possible_within_target"] == {"low": 1, "high": 4}


def test_recovered_time_alone_leaves_missing_slot_unresolved(originals, cutoff):
    result = pilot.addendum_report(*PLAN, originals, *cutoff, [_attempt(2, 120)])
    assert (result["late_returns"], result["times_supplied"]) == (0, 1)
    assert result["supplemented"]["possible_within_target"] == {"low": 2, "high": 3}


def test_cutoff_requires_independent_pin_and_exact_canonical_replay(originals, cutoff):
    raw, _ = cutoff
    summary = json.loads(raw)
    for invalid in (
        (raw, PLAN[1]),
        _pin(raw.rstrip(b"\n")),
        _pin(json.dumps(summary, indent=2).encode() + b"\n"),
        _pin(_wire(dict(summary, missing=True))),  # True == 1 in Python.
        _pin(_wire(dict(summary, reported=5))),
    ):
        with pytest.raises(ValueError):
            pilot.addendum_report(*PLAN, originals, *invalid, [_attempt(5)])


def test_even_an_empty_cutoff_cannot_move_to_a_different_plan():
    empty = _pin(_wire(pilot.replication_report(*PLAN, [])))
    other = _pin(PLAN[0] + b" ")
    # Both rosters have identical counts and the digest of empty evidence.
    with pytest.raises(ValueError):
        pilot.addendum_report(*other, [], *empty, [_attempt(5, plan_sha256=other[1])])


def test_substituted_original_and_matching_update_cannot_replay_cutoff(originals, cutoff):
    # The replacement pair agrees internally and preserves every cutoff count.
    other = "c" * 64
    originals[1] = _attempt(2, manifest_sha256=other)
    changed = pilot.replication_report(*PLAN, originals)
    before = json.loads(cutoff[0])
    assert changed["evidence_sha256"] != before["evidence_sha256"]
    assert changed == dict(before, evidence_sha256=changed["evidence_sha256"])
    update = _attempt(2, 1, manifest_sha256=other)
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, *cutoff, [update])
    # Rewriting the summary to match the substitution still fails the retained pin.
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, _wire(changed), cutoff[1], [update])


def test_withheld_setup_failure_cannot_reenter_as_late_success(originals, cutoff):
    del originals[2]
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, *cutoff, [_attempt(3, 1)])


def test_replaced_row_and_supplement_still_require_their_own_pins(originals, cutoff):
    raw, pin = originals[1]
    originals[1] = (raw + b" ", pin)
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, *cutoff, [_attempt(2, 121)])
    originals[1] = (raw, pin)
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, *cutoff, [(_attempt(2, 121)[0], pin)])


@pytest.mark.parametrize("updates", [
    [],
    [_attempt(5), _attempt(5, 1)],  # Cannot chain a first return and a clock.
    [_attempt(2, 1), _attempt(2, 1)],
    [_attempt(1, 119)],  # Already timed.
    [_attempt(2)],  # Still untimed.
    [_attempt(2, 1, manifest_sha256="f" * 64)],
    [_attempt(2, 1, "run_failed")],
    [_attempt(3, 1, "setup_failed")],
    [_attempt(4, 1)],  # A stop is not a missing return.
    [_attempt(5, 1, manifest_sha256=f"{1:064x}")],
    [_attempt(5, 1, plan_sha256="d" * 64)],
])
def test_reject_invalid_or_repeated_updates(originals, cutoff, updates):
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, originals, *cutoff, updates)


def test_two_late_returns_cannot_share_a_manifest():
    empty = _pin(_wire(pilot.replication_report(*PLAN, [])))
    updates = [_attempt(1), _attempt(5, 1, manifest_sha256=f"{1:064x}")]
    with pytest.raises(ValueError):
        pilot.addendum_report(*PLAN, [], *empty, updates)


def test_invalid_evidence_does_not_echo_private_fields_or_pins(originals, cutoff, capsys, caplog):
    marker = "PRIVATE_SYNTHETIC_CANARY"
    bad_cutoff = _pin(_wire(dict(json.loads(cutoff[0]), notes=marker)))
    bad_return = _attempt(5, notes=marker)
    for saved, update in [(bad_cutoff, _attempt(5)), (cutoff, bad_return)]:
        with pytest.raises(ValueError) as error:
            pilot.addendum_report(*PLAN, originals, *saved, [update])
        diagnostics = repr(error.value) + caplog.text
        for private in (marker, PLAN[1], saved[1], update[1], f"{5:064x}"):
            assert private not in diagnostics
        assert capsys.readouterr() == ("", "")
