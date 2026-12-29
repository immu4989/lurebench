"""Public comparison API: private assignments, exact evidence and closed v1 schemas."""

import json
from hashlib import sha256

import pytest

from lurebench.pilot_comparison import comparison_report
from lurebench.pilot_replication import replication_report


def _raw(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


def _pinned(raw):
    return raw, _digest(raw)


def _plan(study_id, slots=3, target_seconds=60):
    return _raw({
        "schema": "lure-pilot-replication-plan-v1",
        "study_id": study_id,
        "slots": slots,
        "target_seconds": target_seconds,
    })


BASELINE = _plan("a" * 32)
CANDIDATE = _plan("b" * 32)
PAIRS = [
    {"baseline_slot": 2, "candidate_slot": 3, "first": "candidate"},
    {"baseline_slot": 3, "candidate_slot": 1, "first": "baseline"},
    {"baseline_slot": 1, "candidate_slot": 2, "first": "baseline"},
]


def _pairing(baseline=BASELINE, candidate=CANDIDATE, pairs=PAIRS):
    return {
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": _digest(baseline),
        "candidate_plan_sha256": _digest(candidate),
        "baseline_revision_sha256": "c" * 64,
        "candidate_revision_sha256": "d" * 64,
        "pairs": pairs,
    }


PAIRING = _raw(_pairing())


@pytest.fixture(params=["baseline", "candidate"])
def arm(request):
    return request.param


def _attempt(plan, slot=1, elapsed=60, outcome="verified", **changes):
    row = {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": _digest(plan),
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": _digest(plan + str(slot).encode()) if outcome == "verified" else None,
    }
    return _raw({**row, **changes})


def test_only_aggregate_counts_and_entire_replication_summaries_are_exported():
    # Match 1->2, 2->3, 3->1. Neither file order nor equal slot numbers give this result.
    baseline = [_pinned(row) for row in (
        _attempt(BASELINE, 3, 61),
        _attempt(BASELINE, 2, 1, "stopped"),
        _attempt(BASELINE, 1, 60),
    )]
    candidate = [_pinned(row) for row in (
        _attempt(CANDIDATE, 2, 1, "verification_failed"),
        _attempt(CANDIDATE, 1, 60),
        _attempt(CANDIDATE, 3, None, "setup_failed"),
    )]
    expected = {
        "schema": "lure-pilot-comparison-v1",
        "pairing_sha256": _digest(PAIRING),
        "slots": 3,
        "target_seconds": 60,
        "planned_first": {"baseline": 2, "candidate": 1},
        "baseline": replication_report(*_pinned(BASELINE), baseline),
        "candidate": replication_report(*_pinned(CANDIDATE), candidate),
        "verified": {
            "gains": {"low": 0, "high": 0}, "losses": {"low": 1, "high": 1},
            "change": {"low": -1, "high": -1}, "both": 1, "neither": 1, "unresolved": 0,
        },
        "within_target": {
            "gains": {"low": 1, "high": 1}, "losses": {"low": 1, "high": 1},
            "change": {"low": 0, "high": 0}, "both": 0, "neither": 1, "unresolved": 0,
        },
    }
    for left, right in ((baseline, candidate), (baseline[::-1], candidate)):
        result = comparison_report(*_pinned(PAIRING), BASELINE, CANDIDATE, left, right)
        assert type(result) is dict
        # Compare JSON types too: true and 1.0 must not pass as an integer count of 1.
        assert _raw(result) == _raw(expected)


def test_one_untimed_return_changes_evidence_but_does_not_expose_missing_slots(arm):
    plan = BASELINE if arm == "baseline" else CANDIDATE
    raw = _attempt(plan, 3, None)
    for attempt in (raw, raw + b" "):
        rows = [_pinned(attempt)]
        left, right = (rows, []) if arm == "baseline" else ([], rows)
        report = comparison_report(*_pinned(PAIRING), BASELINE, CANDIDATE, left, right)
        summary = report[arm]
        assert summary == replication_report(*_pinned(plan), rows)
        assert summary["evidence_sha256"] == _digest(f"3:{_digest(attempt)}\n".encode())
        assert report["planned_first"] == {"baseline": 2, "candidate": 1}
        assert report["verified"]["unresolved"] == report["within_target"]["unresolved"] == 3
        assert b'"missing_slots"' not in _raw(report)
        assert b'"untimed_verified_slots"' not in _raw(report)


def test_pairing_approval_commits_to_exact_bytes_order_and_external_revision_declarations():
    original = comparison_report(*_pinned(PAIRING), BASELINE, CANDIDATE, [], [])
    for raw in (
        PAIRING.rstrip() + b"\r\n",
        _raw(_pairing(pairs=PAIRS[::-1])),
        _raw(dict(_pairing(), candidate_revision_sha256="e" * 64)),
    ):
        with pytest.raises(ValueError):
            comparison_report(raw, _digest(PAIRING), BASELINE, CANDIDATE, [], [])
        actual = comparison_report(*_pinned(raw), BASELINE, CANDIDATE, [], [])
        assert actual == dict(original, pairing_sha256=_digest(raw))


@pytest.mark.parametrize("slots,target,first", [(1, 1, "baseline"), (200, 86_400, "candidate")])
def test_inclusive_limits_and_one_sided_planned_order(slots, target, first):
    left = _plan("a" * 32, slots, target).ljust(4096)
    right = _plan("b" * 32, slots, target).rjust(4096)
    pairs = [
        {"baseline_slot": i, "candidate_slot": slots + 1 - i, "first": first}
        for i in range(1, slots + 1)
    ]
    raw = _raw(_pairing(left, right, pairs)).ljust(32_768)
    baseline = [_pinned(_attempt(left, i, 604_800).ljust(4096)) for i in range(1, slots + 1)]
    candidate = [_pinned(_attempt(right, i, target).rjust(4096)) for i in range(1, slots + 1)]
    report = comparison_report(*_pinned(raw), left, right, baseline, candidate)
    assert len(_raw(report)) <= 4096
    assert report["pairing_sha256"] == _digest(raw)
    assert report["planned_first"] == {"baseline": 0, "candidate": 0} | {first: slots}
    assert report["verified"]["both"] == slots
    assert report["within_target"]["change"] == {"low": slots, "high": slots}
    with pytest.raises(ValueError):
        comparison_report(*_pinned(raw + b" "), left, right, baseline, candidate)


def _reject_pairing(raw):
    # Approve the actual invalid bytes so the digest check cannot mask a parser defect.
    with pytest.raises(ValueError):
        comparison_report(*_pinned(raw), BASELINE, CANDIDATE, [], [])


def test_pairing_requires_one_strict_utf8_object_and_unique_decoded_keys_at_both_levels():
    for raw in (
        b"", b"null", b"[]", b"[" + PAIRING + b"]", PAIRING + PAIRING, PAIRING + b"\0",
        b"\xef\xbb\xbf" + PAIRING, PAIRING.decode().encode("utf-16-le"),
        PAIRING.decode().encode("utf-32"), PAIRING.replace(b"schema", b"sche\xffma"),
        PAIRING.replace(b'"pairs":', br'"pairs":null,"\u0070airs":'),
        PAIRING.replace(b'"first":', br'"first":"candidate","\u0066irst":', 1),
        PAIRING.replace(b'"baseline_slot":2', b'"baseline_slot":2,"baseline_slot":2'),
        b"[" * 1500 + b"]" * 1500,
    ):
        _reject_pairing(raw)


def test_pairing_and_each_pair_have_exact_fields():
    pairing = _pairing()
    for key in pairing:
        _reject_pairing(_raw({k: v for k, v in pairing.items() if k != key}))
    _reject_pairing(_raw(dict(pairing, schema="lure-pilot-comparison-v1")))
    _reject_pairing(_raw(dict(pairing, notes="private")))
    for key in PAIRS[-1]:
        partial = {k: v for k, v in PAIRS[-1].items() if k != key}
        _reject_pairing(_raw(_pairing(pairs=[*PAIRS[:-1], partial])))
    for invalid in (None, [], "pair", dict(PAIRS[-1], participant="private")):
        _reject_pairing(_raw(_pairing(pairs=[*PAIRS[:-1], invalid])))


def test_revision_pins_are_distinct_from_each_other_and_both_plans(arm):
    pairing = _pairing()
    field = f"{arm}_revision_sha256"
    for key, pin in pairing.items():
        if key.endswith("_sha256") and key != field:
            _reject_pairing(_raw({**pairing, field: pin}))
    for value in (
        None, True, 1, [], {}, "a" * 63, "a" * 65, "A" * 64, "g" * 64,
        "a" * 63 + "０", "a" * 64 + "\n", " " + "a" * 64,
    ):
        _reject_pairing(_raw({**pairing, field: value}))


def test_assignment_covers_every_planned_slot_even_without_returns():
    for invalid in (None, {}, "123", [], PAIRS[:-1], PAIRS + [PAIRS[0]]):
        _reject_pairing(_raw(_pairing(pairs=invalid)))
    for field in ("baseline_slot", "candidate_slot"):
        # Preserve the row count and the other arm's entire permutation.
        for value in (2, 0, -1, 4, None, False, True, "1", 1.0, 1.5, [], {}):
            pairs = [{**pair, field: value} if pair[field] == 1 else pair for pair in PAIRS]
            _reject_pairing(_raw(_pairing(pairs=pairs)))
        key = f'"{field}":'.encode()
        for token in (b"1e0", b"1.00000000000000001", b"NaN", b"Infinity", b"1e9999", b"01"):
            _reject_pairing(PAIRING.replace(key + b"1", key + token))
    for first in (None, 0, True, [], {}, "Baseline", "candidate ", "both"):
        _reject_pairing(_raw(_pairing(pairs=[*PAIRS[:-1], dict(PAIRS[-1], first=first)])))


class _Bytes(bytes):
    pass


class _Text(str):
    pass


def test_approval_is_plain_lowercase_hex_and_inputs_are_plain_bytes():
    pin = _digest(PAIRING)
    for invalid in (
        None, False, 0, [], _Text(pin), pin.encode(), pin.upper(), pin[:-1], pin + "\n",
        " " + pin, _digest(BASELINE),
    ):
        with pytest.raises(ValueError):
            comparison_report(PAIRING, invalid, BASELINE, CANDIDATE, [], [])
    for i, raw in enumerate((PAIRING, BASELINE, CANDIDATE)):
        for invalid in (None, raw.decode(), _Bytes(raw), memoryview(raw), bytearray(raw)):
            inputs = [PAIRING, BASELINE, CANDIDATE]
            inputs[i] = invalid
            with pytest.raises(ValueError):
                comparison_report(inputs[0], pin, inputs[1], inputs[2], [], [])


def test_each_supplied_plan_must_match_its_own_exact_pin():
    for left, right in (
        (CANDIDATE, BASELINE), (BASELINE + b" ", CANDIDATE), (BASELINE, b" " + CANDIDATE),
    ):
        with pytest.raises(ValueError):
            comparison_report(*_pinned(PAIRING), left, right, [], [])
    for arm, plan in (("baseline", BASELINE), ("candidate", CANDIDATE)):
        for pin in (_digest(plan).upper(), _digest(plan) + "\n", "f" * 64, None, []):
            _reject_pairing(_raw({**_pairing(), f"{arm}_plan_sha256": pin}))


def _reject_plans(left, right, pairs=PAIRS):
    pairing = _raw(_pairing(left, right, pairs))
    with pytest.raises(ValueError):
        comparison_report(*_pinned(pairing), left, right, [], [])


def test_different_plan_bytes_are_not_enough_to_establish_distinct_study_ids():
    _reject_plans(BASELINE, BASELINE)
    _reject_plans(BASELINE, BASELINE + b"\n")


def test_both_plans_must_be_v1_with_equal_rosters_and_targets(arm):
    plan = BASELINE if arm == "baseline" else CANDIDATE
    data = json.loads(plan)
    for invalid in (
        _raw(dict(data, slots=4)), _raw(dict(data, target_seconds=61)),
        _raw(dict(data, study_id="F" * 32)), _raw(dict(data, study_id="b" * 31)),
        _raw(dict(data, schema="lure-pilot-replication-plan-v2")), _raw(dict(data, extra=1)),
        plan.replace(b'"slots":3', b'"slots":3,"slots":3'), plan.ljust(4097),
    ):
        if arm == "baseline":
            _reject_plans(invalid, CANDIDATE)
        else:
            _reject_plans(BASELINE, invalid)


def test_agreement_does_not_override_replication_limits_or_plain_integer_rules():
    for slots in (0, 201, True, 1.0):
        pairs = [
            {"baseline_slot": i, "candidate_slot": i, "first": "baseline"}
            for i in range(1, int(slots) + 1)
        ]
        _reject_plans(_plan("a" * 32, slots), _plan("b" * 32, slots), pairs)
    for target in (0, 86_401, True, 60.0, "60"):
        _reject_plans(_plan("a" * 32, 3, target), _plan("b" * 32, 3, target))


@pytest.mark.parametrize("candidate_slot", [1, 2, 3])
def test_manifest_reuse_is_forbidden_across_the_entire_other_arm(candidate_slot):
    # Baseline 1 matches candidate 2; reuse elsewhere must also fail, even if untimed.
    shared = "e" * 64
    left = _pinned(_attempt(BASELINE, 1, None, manifest_sha256=shared))
    right = _pinned(_attempt(CANDIDATE, candidate_slot, 61, manifest_sha256=shared))
    baseline = [_pinned(_attempt(BASELINE, 2)), left]
    with pytest.raises(ValueError):
        comparison_report(*_pinned(PAIRING), BASELINE, CANDIDATE, baseline, [right])


def _reject_attempts(arm, attempts):
    left, right = (attempts, []) if arm == "baseline" else ([], attempts)
    with pytest.raises(ValueError):
        comparison_report(*_pinned(PAIRING), BASELINE, CANDIDATE, left, right)


def test_attempts_require_plain_lists_of_exact_bytes_and_pin_tuples(arm):
    plan = BASELINE if arm == "baseline" else CANDIDATE
    raw, pin = pair = _pinned(_attempt(plan))
    for invalid in (
        None, (pair,), iter([pair]), [None], [list(pair)], [(raw,)], [(*pair, None)],
        [(bytearray(raw), pin)], [(_Bytes(raw), pin)], [(raw, _Text(pin))], [(raw, pin.upper())],
    ):
        _reject_attempts(arm, invalid)


def test_attempt_approval_and_embedded_plan_pin_are_arm_specific(arm):
    plan, other = (BASELINE, CANDIDATE) if arm == "baseline" else (CANDIDATE, BASELINE)
    raw, pin = _pinned(_attempt(plan))
    _reject_attempts(arm, [(raw + b" ", pin)])
    _reject_attempts(arm, [(raw, _digest(_attempt(other)))])
    _reject_attempts(arm, [_pinned(_attempt(other))])
    _reject_attempts(arm, [_pinned(_attempt(other, outcome="run_failed"))])
    _reject_attempts(arm, [_pinned(_attempt(plan + b" "))])


def test_duplicate_slots_repeated_manifests_and_excess_returns_are_not_merged(arm):
    plan = BASELINE if arm == "baseline" else CANDIDATE
    rows = [_pinned(_attempt(plan, i)) for i in range(1, 4)]
    _reject_attempts(arm, [*rows, rows[0]])
    _reject_attempts(arm, [rows[0], rows[2], _pinned(_attempt(plan, 1, 1, "stopped"))])
    shared = json.loads(rows[0][0])["manifest_sha256"]
    _reject_attempts(arm, [rows[0], rows[2], _pinned(_attempt(plan, 2, manifest_sha256=shared))])


def test_invalid_returns_are_not_treated_as_missing_or_rounded_to_target(arm):
    plan = BASELINE if arm == "baseline" else CANDIDATE
    raw = _attempt(plan)
    for invalid in (
        _attempt(plan, schema="lure-pilot-attempt-v2"), _attempt(plan, notes="private"),
        _attempt(plan, outcome="missing"), _attempt(plan, manifest_sha256=None),
        _attempt(plan, manifest_sha256="A" * 64),
        _attempt(plan, outcome="run_failed", manifest_sha256="a" * 64),
        _attempt(plan, 1, 0, "stopped"), _attempt(plan, 1, 604_801), _attempt(plan, 1, True),
        raw.replace(b'"slot":1', b'"slot":2,"slot":1'), raw.ljust(4097),
        raw.replace(b'"elapsed_seconds":60', b'"elapsed_seconds":60.00000000000000001'),
    ):
        _reject_attempts(arm, [_pinned(invalid)])
    for slot in (0, 4, True, 1.0, "1", None):
        _reject_attempts(arm, [_pinned(_attempt(plan, slot))])
