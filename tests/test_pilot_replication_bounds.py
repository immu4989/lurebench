"""Check synthetic pilot bounds against every completion of small rosters."""

import json
from hashlib import sha256
from itertools import product
from random import Random

from lurebench.pilot_replication import replication_report

TARGET = 37
OUTCOMES = ("verified", "setup_failed", "run_failed", "verification_failed", "stopped")
OBSERVATIONS = (None, *product(OUTCOMES, (None, TARGET - 1, TARGET, TARGET + 1)))


def _pinned(document):
    raw = (json.dumps(document) + "\n").encode("utf-8")
    return raw, sha256(raw).hexdigest()


def _plan(slots):
    return _pinned(
        {
            "schema": "lure-pilot-replication-plan-v1",
            "study_id": "ab" * 16,
            "slots": slots,
            "target_seconds": TARGET,
        }
    )


def _attempt(plan_pin, slot, observation):
    outcome, elapsed = observation
    return _pinned(
        {
            "schema": "lure-pilot-attempt-v1",
            "plan_sha256": plan_pin,
            "slot": slot,
            "outcome": outcome,
            "elapsed_seconds": elapsed,
            "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
        }
    )


def _possibilities(observation):
    # All four nonverified outcomes are equivalent for the two bounds.
    if observation is None:
        return ("unverified", "within", "over")
    outcome, elapsed = observation
    if outcome != "verified":
        return ("unverified",)
    if elapsed is None:
        return ("within", "over")
    return ("within",) if elapsed <= TARGET else ("over",)


def _bounds(roster):
    verified, timely = [], []
    for completion in product(*map(_possibilities, roster)):
        timely.append(completion.count("within"))
        verified.append(completion.count("within") + completion.count("over"))
    return (
        {"low": min(verified), "high": max(verified)},
        {"low": min(timely), "high": max(timely)},
    )


def test_all_small_rosters_have_attainable_bounds_and_preserve_observations():
    for slots in range(1, 4):
        plan, pin = _plan(slots)
        records = {
            (slot, obs): _attempt(pin, slot, obs)
            for slot in range(1, slots + 1)
            for obs in OBSERVATIONS
            if obs is not None
        }
        for roster in product(OBSERVATIONS, repeat=slots):
            attempts = [records[slot, obs] for slot, obs in enumerate(roster, 1) if obs is not None]
            report = replication_report(plan, pin, attempts)
            outcomes = [obs[0] for obs in roster if obs is not None]
            assert report["reported"] == len(outcomes), roster
            assert report["missing"] == roster.count(None), roster
            assert report["outcomes"] == {key: outcomes.count(key) for key in OUTCOMES}, roster
            assert report["verified_timing"] == {
                "within_target": roster.count(("verified", TARGET - 1))
                + roster.count(("verified", TARGET)),
                "over_target": roster.count(("verified", TARGET + 1)),
                "unknown": roster.count(("verified", None)),
            }, roster
            verified, timely = _bounds(roster)
            assert report["possible_verified"] == verified, roster
            assert report["possible_within_target"] == timely, roster


def test_seeded_permutations_bind_exact_attempt_bytes_in_numeric_slot_order():
    plan, pin = _plan(len(OBSERVATIONS))
    attempts, lines = [], []
    for slot, obs in enumerate(OBSERVATIONS, 1):
        if obs is None or slot in (6, 13):
            continue
        raw, digest = _attempt(pin, slot, obs)
        attempts.append((raw, digest))
        lines.append(f"{slot}:{digest}\n")

    expected = sha256("".join(lines).encode("ascii")).hexdigest()
    baseline = replication_report(plan, pin, attempts)
    assert baseline["evidence_sha256"] == expected
    rng = Random(20261229)
    for _ in range(20):
        rng.shuffle(attempts)
        assert replication_report(plan, pin, attempts) == baseline
