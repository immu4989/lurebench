"""Synthetic coordinator follow-up: distinguish absent reports from absent clocks."""

import json
from hashlib import sha256
from itertools import product

import pytest

from lurebench.pilot_replication import replication_accounting, replication_report

TARGET = 60
FAILURES = ("setup_failed", "run_failed", "verification_failed", "stopped")
UNTIMED = ("verified", None)
LATE = ("verified", TARGET + 1)


def _wire(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _pin(raw):
    return raw, sha256(raw).hexdigest()


def _plan(slots):
    plan = {
        "schema": "lure-pilot-replication-plan-v1",
        "study_id": "ab" * 16,
        "slots": slots,
        "target_seconds": TARGET,
    }
    return _pin(_wire(plan))


def _attempt(pin, slot, observation):
    outcome, seconds = observation
    row = {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": pin,
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": seconds,
        "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
    }
    return _pin(_wire(row))


def _check_roster(roster):
    # The fixture's positions, not the order of submitted records, define the slots.
    slots = len(roster)
    plan, pin = _plan(slots)
    missing = [i for i, obs in enumerate(roster, 1) if obs is None]
    untimed = [i for i, obs in enumerate(roster, 1) if obs == UNTIMED]
    attempts, lines, outcomes = [], [], []
    for slot, obs in enumerate(roster, 1):
        if obs is not None:
            raw, digest = _attempt(pin, slot, obs)
            attempts.append((raw, digest))
            lines.append(f"{slot}:{digest}\n")
            outcomes.append(obs[0])

    evidence = sha256("".join(lines).encode("ascii")).hexdigest()
    expected_private = {
        "schema": "lure-pilot-followup-v1",
        "plan_sha256": pin,
        "evidence_sha256": evidence,
        "missing_slots": missing,
        "untimed_verified_slots": untimed,
    }
    # For the upper bounds, exclude only known non-successes and (for timing)
    # known late successes. A failure without a clock is still a non-success.
    verified = outcomes.count("verified")
    failed = len(outcomes) - verified
    late = sum(
        seconds > TARGET
        for outcome, seconds in filter(None, roster)
        if outcome == "verified" and seconds is not None
    )
    timely = verified - late - len(untimed)
    expected_summary = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": pin,
        "evidence_sha256": evidence,
        "slots": slots,
        "target_seconds": TARGET,
        "reported": len(outcomes),
        "missing": len(missing),
        "outcomes": {key: outcomes.count(key) for key in ("verified", *FAILURES)},
        "verified_timing": {
            "within_target": timely,
            "over_target": late,
            "unknown": len(untimed),
        },
        "possible_verified": {"low": verified, "high": slots - failed},
        "possible_within_target": {"low": timely, "high": slots - failed - late},
    }

    result = replication_accounting(plan, pin, attempts[::-1])
    assert type(result) is tuple
    summary, private = result
    legacy = replication_report(plan, pin, attempts)
    assert type(summary) is type(private) is type(legacy) is dict
    # Exact wire comparisons reject additional disclosures and bool/float counts.
    assert _wire(summary) == _wire(expected_summary) == _wire(legacy), roster
    assert _wire(private) == _wire(expected_private), roster
    absent, unknown = private["missing_slots"], private["untimed_verified_slots"]
    assert type(absent) is type(unknown) is list
    assert set(absent).isdisjoint(unknown)
    return summary, private


@pytest.mark.parametrize("slots", [1, 2, 3])
def test_every_small_roster_identifies_exactly_the_slots_needing_followup(slots):
    clocks = (None, TARGET - 1, TARGET, TARGET + 1)
    observations = (None, *product(("verified", *FAILURES), clocks))
    for roster in product(observations, repeat=slots):
        _check_roster(roster)


@pytest.mark.parametrize("failure", FAILURES)
def test_withholding_a_failure_adds_only_that_slot_to_missing(failure):
    before, first = _check_roster((UNTIMED, (failure, None), LATE, None))
    after, second = _check_roster((UNTIMED, None, LATE, None))
    assert first["missing_slots"] == [4]
    assert second["missing_slots"] == [2, 4]
    assert first["untimed_verified_slots"] == second["untimed_verified_slots"] == [1]
    assert first["evidence_sha256"] != second["evidence_sha256"]
    assert before["possible_within_target"] == {"low": 0, "high": 2}
    assert after["possible_within_target"] == {"low": 0, "high": 3}


@pytest.mark.parametrize("pattern", [(None,), (UNTIMED,), (None, UNTIMED)])
def test_maximum_roster_numeric_order_and_private_size(pattern):
    _, private = _check_roster(pattern * (200 // len(pattern)))
    assert len(_wire(private)) <= 4096


def test_swapping_missing_and_untimed_changes_only_evidence_in_summary(capsys):
    left, first = _check_roster((None, UNTIMED, LATE))
    right, second = _check_roster((UNTIMED, None, LATE))
    assert first["missing_slots"] == second["untimed_verified_slots"] == [1]
    assert second["missing_slots"] == first["untimed_verified_slots"] == [2]
    assert left["evidence_sha256"] != right["evidence_sha256"]
    assert left == dict(right, evidence_sha256=left["evidence_sha256"])
    assert capsys.readouterr() == ("", "")


def test_changed_or_duplicate_return_is_not_a_nonresponse():
    plan, pin = _plan(3)
    raw, digest = _attempt(pin, 2, UNTIMED)
    changed = raw + b" "
    conflict = _attempt(pin, 2, ("stopped", None))
    for api in (replication_accounting, replication_report):
        with pytest.raises(ValueError):
            api(plan, pin, [(changed, digest)])
        with pytest.raises(ValueError):
            api(plan, pin, [(raw, digest), conflict])
    _, original = replication_accounting(plan, pin, [(raw, digest)])
    _, repinned = replication_accounting(plan, pin, [_pin(changed)])
    assert original["evidence_sha256"] != repinned["evidence_sha256"]
    assert original == dict(repinned, evidence_sha256=original["evidence_sha256"])
