"""Check paired pilot metrics against every compatible complete synthetic world."""

import json
from hashlib import sha256
from itertools import permutations, product

from lurebench.pilot_comparison import comparison_report

TARGET = 60
TIMELY = ("verified", TARGET)
LATE = ("verified", TARGET + 1)
UNTIMED = ("verified", None)


def _completions(row):
    # Each complete return has one joint (verified, within_target) score.
    failed, timely, late = (0, 0), (1, 1), (1, 0)
    if row is None:
        return failed, timely, late
    outcome, seconds = row
    if outcome != "verified":
        return (failed,)
    if seconds is None:
        return timely, late
    return (timely,) if seconds <= TARGET else (late,)


def _bounds(values):
    return {"low": min(values), "high": max(values)}


def _metric(worlds, column, slots):
    # Take extrema of whole-roster counts separately. No one world need
    # attain the three extrema together, even for a single missing pair.
    gains, losses, changes = [], [], []
    possible = [set() for _ in range(slots)]
    for world in worlds:
        scores = [score[column] for score in world]
        before, after = scores[:slots], scores[slots:]
        pairs = list(zip(before, after, strict=True))
        gains.append(pairs.count((0, 1)))
        losses.append(pairs.count((1, 0)))
        changes.append(sum(after) - sum(before))
        for seen, pair in zip(possible, pairs, strict=True):
            seen.add(pair)
    return {
        "gains": _bounds(gains),
        "losses": _bounds(losses),
        "change": _bounds(changes),
        "both": possible.count({(1, 1)}),
        "neither": possible.count({(0, 0)}),
        "unresolved": sum(len(seen) > 1 for seen in possible),
    }


def _pinned(document):
    raw = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    return raw, sha256(raw).hexdigest()


def _arm(study, roster, assigned_slots):
    plan, pin = _pinned(
        {
            "schema": "lure-pilot-replication-plan-v1",
            "study_id": study,
            "slots": len(roster),
            "target_seconds": TARGET,
        }
    )
    attempts = []
    for slot, row in sorted(zip(assigned_slots, roster, strict=True)):
        if row is None:
            continue
        outcome, seconds = row
        attempt = {
            "schema": "lure-pilot-attempt-v1",
            "plan_sha256": pin,
            "slot": slot,
            "outcome": outcome,
            "elapsed_seconds": seconds,
            "manifest_sha256": study + f"{slot:032x}" if outcome == "verified" else None,
        }
        attempts.append(_pinned(attempt))
    return plan, pin, attempts


def _check(baseline, candidate, assignments):
    # Both rosters start in matched order. Renumber only the wire inputs;
    # the reference never needs to interpret a pairing or sort a return.
    slots = len(baseline)
    worlds = list(product(*map(_completions, baseline + candidate)))
    verified = _metric(worlds, 0, slots)
    timely = _metric(worlds, 1, slots)
    base_plan, base_pin, base_rows = _arm("ab" * 16, baseline, range(1, slots + 1))
    for assignment in assignments:
        plan, pin, rows = _arm("cd" * 16, candidate, assignment)
        pairs = [
            {
                "baseline_slot": i,
                "candidate_slot": j,
                "first": "candidate" if i % 2 else "baseline",
            }
            for i, j in enumerate(assignment, 1)
        ]
        pairing = _pinned(
            {
                "schema": "lure-pilot-pairing-v1",
                "baseline_plan_sha256": base_pin,
                "candidate_plan_sha256": pin,
                "baseline_revision_sha256": "1" * 64,
                "candidate_revision_sha256": "2" * 64,
                "pairs": pairs[::-1],
            }
        )
        report = comparison_report(*pairing, base_plan, plan, base_rows[::-1], rows)
        case = baseline, candidate, assignment
        assert report["verified"] == verified, case
        assert report["within_target"] == timely, case
        assert report["planned_first"] == {"baseline": slots // 2, "candidate": (slots + 1) // 2}


def test_every_small_roster_and_matching():
    observations = (None, UNTIMED, TIMELY, LATE, ("setup_failed", 1), ("stopped", None))
    for slots in (1, 2):
        for roster in product(observations, repeat=2 * slots):
            _check(roster[:slots], roster[slots:], permutations(range(1, slots + 1)))


def test_non_self_inverse_assignments_and_unbalanced_order():
    _check(
        (TIMELY, ("stopped", None), LATE),
        (("verification_failed", 1), UNTIMED, None),
        permutations((1, 2, 3)),
    )


def test_six_slot_pilot_with_missing_reports_and_clock():
    _check(
        (
            TIMELY,
            ("setup_failed", 1),
            ("run_failed", None),
            ("verified", 55),
            ("verified", 45),
            UNTIMED,
        ),
        (("verification_failed", 1), ("verified", 55), TIMELY, None, None, ("verified", 40)),
        [(1, 2, 3, 4, 5, 6), (3, 1, 4, 6, 2, 5)],
    )
