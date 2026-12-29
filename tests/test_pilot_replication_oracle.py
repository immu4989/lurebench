"""Enumerate complete pilots first, then hide reports and clocks independently."""

import json
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product

import pytest

from lurebench.pilot_replication import replication_report

FAILURES = ("setup_failed", "run_failed", "verification_failed", "stopped")


def _encode(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _pin(raw):
    return raw, sha256(raw).hexdigest()


def _plan(target):
    plan = {
        "schema": "lure-pilot-replication-plan-v1",
        "study_id": "cd" * 16,
        "slots": 4,
        "target_seconds": target,
    }
    return _pin(_encode(plan))


def _attempt(pin, slot, outcome, seconds):
    return {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": pin,
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": seconds,
        "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
    }


def _attainable(target, late):
    # One distinct fast non-success per slot suffices: each scores (0, 0).
    # Cross 3**4 complete worlds with 3**4 ways to erase evidence. A missing
    # return hides both fields; a missing clock leaves the outcome intact.
    choices = [(("verified", target), ("verified", late), (failure, 1)) for failure in FAILURES]
    scores = defaultdict(set)
    for world in product(*choices):
        verified = sum(outcome == "verified" for outcome, _ in world)
        timely = world.count(("verified", target))
        views = [(None, (outcome, None), (outcome, seconds)) for outcome, seconds in world]
        for roster in product(*views):
            scores[roster].add((verified, timely))
    return scores


@pytest.mark.parametrize("target,late", [(1, 2), (86_400, 604_800)])
def test_every_censored_roster_matches_the_complete_worlds(target, late):
    plan, pin = _plan(target)
    scores = _attainable(target, late)
    assert len(scores) == 6**4
    for roster, points in scores.items():
        rows = {slot: row for slot, row in enumerate(roster, 1) if row is not None}
        attempts = [_pin(_encode(_attempt(pin, slot, *row))) for slot, row in rows.items()]
        lines = "".join(
            f"{slot}:{digest}\n" for slot, (_, digest) in zip(rows, attempts, strict=True)
        )
        observed = Counter(outcome for outcome, _ in rows.values())
        verified, timely = zip(*points, strict=True)
        expected = {
            "schema": "lure-pilot-replication-v1",
            "plan_sha256": pin,
            "evidence_sha256": sha256(lines.encode("ascii")).hexdigest(),
            "slots": 4,
            "target_seconds": target,
            "reported": len(rows),
            "missing": roster.count(None),
            "outcomes": {key: observed[key] for key in ("verified", *FAILURES)},
            "verified_timing": {
                "within_target": roster.count(("verified", target)),
                "over_target": roster.count(("verified", late)),
                "unknown": roster.count(("verified", None)),
            },
            "possible_verified": {"low": min(verified), "high": max(verified)},
            "possible_within_target": {"low": min(timely), "high": max(timely)},
        }
        # Compare the closed wire schema: no invented rates, bools or float counts.
        actual = replication_report(plan, pin, attempts[::-1])
        assert _encode(actual) == _encode(expected), roster


@pytest.mark.parametrize("overlap", ["slot", "manifest"])
def test_reencoded_overlap_rejected_for_every_timing_pair(overlap):
    plan, pin = _plan(1)
    for left, right in product((None, 1, 2), repeat=2):
        first = _attempt(pin, 1, "verified", left)
        second = _attempt(pin, 2, "verified", right)
        if overlap == "slot":
            second["slot"] = first["slot"]
        else:
            second["manifest_sha256"] = first["manifest_sha256"]
        # Different bytes, even when the decoded manifest is the same.
        escaped = _encode(second).replace(b"0" * 63, rb"\u0030" * 63)
        assert escaped != _encode(second) and json.loads(escaped) == second
        pair = [_pin(_encode(first)), _pin(escaped)]
        assert replication_report(plan, pin, pair[1:])["reported"] == 1
        with pytest.raises(ValueError):
            replication_report(plan, pin, pair)


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_auto_detectable_json_without_bom_is_not_utf8(encoding):
    plan, pin = _plan(1)
    row = _attempt(pin, 1, "verified", None)
    raw = _encode(row).decode().encode(encoding)
    assert json.loads(raw) == row  # A generic byte reader would accept the report.
    with pytest.raises(ValueError):
        replication_report(plan, pin, [_pin(raw)])
    with pytest.raises(ValueError):
        replication_report(*_pin(plan.decode().encode(encoding)), [])


def test_sub_float_precision_cannot_turn_a_late_time_into_a_tie():
    plan, pin = _plan(1)
    row = _attempt(pin, 1, "verified", 1)
    raw = _encode(row).replace(b'"elapsed_seconds":1', b'"elapsed_seconds":1.0000000000000001')
    assert json.loads(raw)["elapsed_seconds"] == 1.0  # Rounded by ordinary JSON decoding.
    with pytest.raises(ValueError):
        replication_report(plan, pin, [_pin(raw)])
