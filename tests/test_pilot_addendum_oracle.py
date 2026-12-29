"""Recover two-slot bounds from complete synthetic worlds, before and after disclosure."""

import json
from collections import defaultdict
from hashlib import sha256
from itertools import product

import pytest

from lurebench.pilot_replication import addendum_report

TARGET = 60
CLOCKS = (1, TARGET, TARGET + 1)
OUTCOMES = ("verified", "setup_failed", "run_failed", "verification_failed", "stopped")
ROWS = tuple(product(OUTCOMES, (None, *CLOCKS)))
UNTIMED = ("verified", None)
TIMED = tuple(("verified", t) for t in CLOCKS)


def _wire(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _pinned(doc):
    raw = _wire(doc)
    return raw, sha256(raw).hexdigest()


PLAN = _pinned({
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "ab" * 16,
    "slots": 2,
    "target_seconds": TARGET,
})


def _attempt(slot, row, manifest=None):
    outcome, elapsed = row
    return _pinned({
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PLAN[1],
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": f"{manifest or slot:064x}" if outcome == "verified" else None,
    })


@pytest.fixture(scope="module")
def snapshots():
    # Hide a return, hide just its clock, or disclose it in full.
    scores = defaultdict(set)
    for world in product(product(OUTCOMES, CLOCKS), repeat=2):
        verified = sum(outcome == "verified" for outcome, _ in world)
        timely = sum(outcome == "verified" and t <= TARGET for outcome, t in world)
        views = [(None, (outcome, None), (outcome, t)) for outcome, t in world]
        for roster in product(*views):
            scores[roster].add((verified, timely))
    return {roster: _snapshot(roster, points) for roster, points in scores.items()}


def _snapshot(roster, scores):
    returns = {i: _attempt(i, row) for i, row in enumerate(roster, 1) if row}
    lines = "".join(f"{i}:{pin}\n" for i, (_, pin) in returns.items())
    observed = [row[0] for row in roster if row]
    verified, timely = zip(*scores, strict=True)
    summary = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": PLAN[1],
        "evidence_sha256": sha256(lines.encode()).hexdigest(),
        "slots": 2,
        "target_seconds": TARGET,
        "reported": len(returns),
        "missing": roster.count(None),
        "outcomes": {key: observed.count(key) for key in OUTCOMES},
        "verified_timing": {
            "within_target": roster.count(TIMED[0]) + roster.count(TIMED[1]),
            "over_target": roster.count(TIMED[2]),
            "unknown": roster.count(UNTIMED),
        },
        "possible_verified": {"low": min(verified), "high": max(verified)},
        "possible_within_target": {"low": min(timely), "high": max(timely)},
    }
    return returns, summary


def test_every_nonempty_two_slot_disclosure(snapshots):
    unchanged = [(row, row) for row in (None, *ROWS)]
    first = [(None, row) for row in ROWS]
    clocks = [(UNTIMED, row) for row in TIMED]
    for changes in product(unchanged + first + clocks, repeat=2):
        before, after = zip(*changes, strict=True)
        if before == after:
            continue
        original, cutoff = snapshots[before]
        completed, supplemented = snapshots[after]
        extra = [completed[i] for i, (old, new) in enumerate(changes, 1) if old != new]
        raw, pin = _pinned(cutoff)
        actual = addendum_report(*PLAN, list(original.values())[::-1], raw, pin, extra[::-1])
        expected = {
            "schema": "lure-pilot-addendum-v1",
            "cutoff_sha256": pin,
            "cutoff": cutoff,
            "supplemented": supplemented,
            "late_returns": sum(change in first for change in changes),
            "times_supplied": sum(change in clocks for change in changes),
        }
        assert _wire(actual) == _wire(expected), changes


def _reject(snapshots, old, *extra):
    original, cutoff = snapshots[old, None]
    with pytest.raises(ValueError):
        addendum_report(*PLAN, list(original.values()), *_pinned(cutoff), list(extra))


def test_no_empty_repeated_or_chained_updates(snapshots):
    _reject(snapshots, None)
    for old, new in product(ROWS, repeat=2):
        # Even a valid missing -> untimed -> timed chain is not one disclosure.
        _reject(snapshots, None, _attempt(1, old), _attempt(1, new))
        if old != UNTIMED or new not in TIMED:
            _reject(snapshots, old, _attempt(1, new))


def test_no_manifest_substitution_or_reuse_across_or_within_batches(snapshots):
    for new in (UNTIMED, *TIMED):
        _reject(snapshots, UNTIMED, _attempt(1, new, manifest=3))
        reused = _attempt(2, new, manifest=1)
        for first in (UNTIMED, *TIMED):
            _reject(snapshots, first, reused)
            _reject(snapshots, None, _attempt(1, first), reused)
