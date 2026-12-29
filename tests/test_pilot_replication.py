"""Offline pilot replication: exact evidence bytes, closed schemas and bounded inputs."""

import json
from hashlib import sha256

import pytest

from lurebench.pilot_replication import replication_report


def _raw(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


def _pinned(raw):
    return raw, _digest(raw)


PLAN = {
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "0123456789abcdef" * 2,
    "slots": 12,
    "target_seconds": 60,
}
PLAN_RAW, PLAN_PIN = _pinned(_raw(PLAN))
FAILURES = ("setup_failed", "run_failed", "verification_failed", "stopped")


def _attempt(slot=1, outcome="verified", elapsed=None, *, plan=PLAN_RAW):
    return {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": _digest(plan),
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
    }


ATTEMPT_RAW, ATTEMPT_PIN = _pinned(_raw(_attempt()))


def test_mixed_reports_preserve_missing_failed_stopped_and_untimed_slots():
    # Build the expected evidence in numeric slot order, then vary submission order.
    rows = [
        _attempt(1, "setup_failed", 1),
        _attempt(2, elapsed=60),
        _attempt(4, "run_failed"),
        _attempt(5, elapsed=61),
        _attempt(7, "verification_failed", 60),
        _attempt(9, "stopped", 604_800),
        _attempt(10),
        _attempt(12, elapsed=1),
    ]
    pairs = [_pinned(_raw(row)) for row in rows]
    lines = "".join(f"{row['slot']}:{pin}\n" for row, (_, pin) in zip(rows, pairs, strict=True))
    expected = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": PLAN_PIN,
        "slots": 12,
        "target_seconds": 60,
        "reported": 8,
        "missing": 4,
        "outcomes": {
            "verified": 4,
            "setup_failed": 1,
            "run_failed": 1,
            "verification_failed": 1,
            "stopped": 1,
        },
        "verified_timing": {"within_target": 2, "over_target": 1, "unknown": 1},
        "possible_verified": {"low": 4, "high": 8},
        "possible_within_target": {"low": 2, "high": 7},
        "evidence_sha256": _digest(lines.encode("ascii")),
    }
    for submitted in (pairs, pairs[::-1], pairs[1::2] + pairs[::2]):
        actual = replication_report(PLAN_RAW, PLAN_PIN, submitted)
        # JSON comparison distinguishes true and 1.0 from an integer count of 1.
        assert type(actual) is dict
        assert _raw(actual) == _raw(expected)


def test_no_submissions_still_accounts_for_the_entire_plan():
    plan = _raw(dict(PLAN, slots=1, target_seconds=1))
    report = replication_report(plan, _digest(plan), [])
    assert report["reported"] == 0
    assert report["missing"] == 1
    assert report["outcomes"] == dict.fromkeys(("verified", *FAILURES), 0)
    assert report["verified_timing"] == {"within_target": 0, "over_target": 0, "unknown": 0}
    assert report["possible_verified"] == report["possible_within_target"] == {"low": 0, "high": 1}
    assert report["evidence_sha256"] == _digest(b"")


def test_full_capacity_including_last_preassigned_slot_and_longest_verified_time():
    plan = _raw(dict(PLAN, slots=200, target_seconds=86_400))
    pairs = [
        _pinned(_raw(_attempt(slot, elapsed=604_800, plan=plan))) for slot in range(1, 201)
    ]
    report = replication_report(plan, _digest(plan), pairs)
    assert report["reported"] == report["outcomes"]["verified"] == 200
    assert report["missing"] == 0
    assert report["verified_timing"]["over_target"] == 200
    with pytest.raises(ValueError):
        replication_report(plan, _digest(plan), [*pairs, pairs[0]])


def test_byte_caps_are_inclusive_and_count_legal_json_whitespace():
    plan = PLAN_RAW.ljust(4096)
    attempt = _raw(_attempt(plan=plan)).rjust(4096)
    report = replication_report(plan, _digest(plan), [_pinned(attempt)])
    assert report["plan_sha256"] == _digest(plan)
    assert report["evidence_sha256"] == _digest(f"1:{_digest(attempt)}\n".encode())
    with pytest.raises(ValueError):
        replication_report(plan + b" ", _digest(plan + b" "), [])
    with pytest.raises(ValueError):
        replication_report(plan, _digest(plan), [_pinned(attempt + b" ")])


def test_equivalent_json_requires_new_approvals_and_rebinding_to_exact_plan_bytes():
    plan = json.dumps(PLAN, indent=2).encode() + b"\r\n"
    with pytest.raises(ValueError):
        replication_report(plan, PLAN_PIN, [])
    with pytest.raises(ValueError):
        replication_report(plan, _digest(plan), [(ATTEMPT_RAW, ATTEMPT_PIN)])

    row = _attempt(plan=plan)
    compact = _raw(row)
    alternate = json.dumps(row).encode().replace(b"verified", br"verifi\u0065d")
    with pytest.raises(ValueError):
        replication_report(plan, _digest(plan), [(alternate, _digest(compact))])
    first = replication_report(plan, _digest(plan), [_pinned(compact)])
    second = replication_report(plan, _digest(plan), [_pinned(alternate)])
    assert first["evidence_sha256"] != second["evidence_sha256"]
    assert second == dict(first, evidence_sha256=_digest(f"1:{_digest(alternate)}\n".encode()))


def _reject_document(role, raw):
    # Re-pin the invalid document so rejection can't be due to a stale digest.
    with pytest.raises(ValueError):
        if role == "plan":
            replication_report(raw, _digest(raw), [])
        else:
            replication_report(PLAN_RAW, PLAN_PIN, [_pinned(raw)])


@pytest.mark.parametrize("role", ["plan", "attempt"])
def test_only_the_exact_fields_for_the_expected_role_are_allowed(role):
    data, other = (PLAN, _attempt()) if role == "plan" else (_attempt(), PLAN)
    _reject_document(role, _raw(other))
    _reject_document(role, _raw(dict(data, schema=other["schema"])))
    _reject_document(role, _raw(dict(data, schema="lure-pilot-replication-v1")))
    for field in data:
        _reject_document(role, _raw({k: v for k, v in data.items() if k != field}))
    for field in ("name", "timestamp", "path", "version", "log", "case_id", "notes"):
        _reject_document(role, _raw({**data, field: "unrequested metadata"}))


@pytest.mark.parametrize("role", ["plan", "attempt"])
def test_strict_utf8_single_object_with_unique_decoded_keys(role):
    raw = PLAN_RAW if role == "plan" else ATTEMPT_RAW
    for invalid in (
        b"", b"null", b"[]", b"[" + raw + b"]", raw + raw, raw + b"\x00",
        b"\xef\xbb\xbf" + raw, raw.decode().encode("utf-16"), raw.decode().encode("utf-32"),
        raw.replace(b"schema", b"sche\xffma"),
        raw.replace(b'"schema":', b'"schema":null,"schema":'),
        raw.replace(b'"schema":', br'"schema":null,"\u0073chema":'),
    ):
        _reject_document(role, invalid)
    # Even a repeated field with the same value is not unambiguous input.
    key = b'"slots":12' if role == "plan" else b'"slot":1'
    _reject_document(role, raw.replace(key, key + b"," + key))


@pytest.mark.parametrize("field,too_large", [
    ("slots", 201), ("target_seconds", 86_401), ("slot", 13), ("elapsed_seconds", 604_801),
])
def test_plain_positive_integers_only_with_per_field_upper_limits(field, too_large):
    role, data = ("plan", PLAN) if field in PLAN else ("attempt", _attempt())
    for value in (0, -1, too_large, True, False, 1.0, 1.5, "1", [], {}):
        _reject_document(role, _raw({**data, field: value}))
    if field != "elapsed_seconds":
        _reject_document(role, _raw({**data, field: None}))
    for token in (b"1e0", b"NaN", b"Infinity", b"1e9999", b"01", b"+1"):
        _reject_document(role, _raw({**data, field: "number"}).replace(b'"number"', token))


@pytest.mark.parametrize("field,width", [
    ("study_id", 32), ("manifest_sha256", 64), ("plan_sha256", 64),
])
def test_identifiers_require_exact_width_lowercase_ascii_hex(field, width):
    role, data = ("plan", PLAN) if field in PLAN else ("attempt", _attempt())
    prefix = "a" * (width - 1)
    for value in (
        None, False, 0, [], {}, "", prefix, prefix + "00", prefix + "F", prefix + "g",
        prefix + "０", prefix + "١", prefix + " ", prefix + "a\n", prefix + "a\x00",
    ):
        _reject_document(role, _raw({**data, field: value}))


@pytest.mark.parametrize("outcome", [
    None, True, 1, [], {}, "", "VERIFIED", "verified ", "stopped\n", "missing", "abandoned",
])
def test_outcome_is_closed_and_missing_has_no_record(outcome):
    _reject_document("attempt", _raw(dict(_attempt(), outcome=outcome)))
    _reject_document("attempt", _raw(dict(_attempt(1, "stopped"), outcome=outcome)))


@pytest.mark.parametrize("outcome", FAILURES)
def test_nonverified_outcomes_require_explicit_null_manifest_and_validate_time(outcome):
    row = _attempt(1, outcome, 1)
    report = replication_report(PLAN_RAW, PLAN_PIN, [_pinned(_raw(row))])
    assert report["outcomes"][outcome] == 1
    assert report["verified_timing"] == {"within_target": 0, "over_target": 0, "unknown": 0}
    for value in ("a" * 64, "", False, 0):
        _reject_document("attempt", _raw(dict(row, manifest_sha256=value)))
    _reject_document("attempt", _raw(dict(row, elapsed_seconds=0)))
    del row["manifest_sha256"]
    _reject_document("attempt", _raw(row))


@pytest.mark.parametrize("other", [
    _attempt(1),
    _attempt(1, "stopped"),
    dict(_attempt(1, elapsed=1), manifest_sha256="b" * 64),
    dict(_attempt(12, elapsed=61), manifest_sha256=_attempt(1)["manifest_sha256"]),
])
def test_nonadjacent_duplicate_slots_or_verified_manifests_are_never_merged(other):
    pairs = [_pinned(_raw(row)) for row in (_attempt(1), _attempt(6, "run_failed"), other)]
    for submitted in (pairs, pairs[::-1]):
        with pytest.raises(ValueError):
            replication_report(PLAN_RAW, PLAN_PIN, submitted)


@pytest.mark.parametrize("outcome", ["verified", *FAILURES])
def test_each_individually_approved_record_must_bind_to_this_study(outcome):
    other_plan = _raw(dict(PLAN, study_id="f" * 32))
    other = _pinned(_raw(_attempt(2, outcome, plan=other_plan)))
    with pytest.raises(ValueError):
        replication_report(PLAN_RAW, PLAN_PIN, [(ATTEMPT_RAW, ATTEMPT_PIN), other])


def test_pins_are_not_interchangeable_between_attempts():
    second_raw, second_pin = _pinned(_raw(_attempt(2)))
    swapped = [(ATTEMPT_RAW, second_pin), (second_raw, ATTEMPT_PIN)]
    with pytest.raises(ValueError):
        replication_report(PLAN_RAW, PLAN_PIN, swapped)


def test_embedded_plan_pin_cannot_be_normalized_even_when_the_digest_matches():
    for pin in (PLAN_PIN.upper(), PLAN_PIN + "\n", " " + PLAN_PIN):
        _reject_document("attempt", _raw(dict(_attempt(), plan_sha256=pin)))


class _Bytes(bytes):
    pass


class _Text(str):
    pass


class _Pairs(list):
    pass


class _Pair(tuple):
    pass


@pytest.mark.parametrize("role", ["plan", "attempt"])
def test_exact_raw_and_digest_types_and_no_normalization_of_external_pins(role):
    raw, pin = (PLAN_RAW, PLAN_PIN) if role == "plan" else (ATTEMPT_RAW, ATTEMPT_PIN)

    def reject(source, digest):
        with pytest.raises(ValueError):
            if role == "plan":
                replication_report(source, digest, [])
            else:
                replication_report(PLAN_RAW, PLAN_PIN, [(source, digest)])

    sources = (None, raw.decode(), _Bytes(raw), bytearray(raw), memoryview(raw), json.loads(raw))
    for source in sources:
        reject(source, pin)
    for digest in (
        None, False, 0, _Text(pin), pin.encode(), "", "0" * 64, pin.upper(), pin[:-1],
        pin + "0", pin + "\n", " " + pin, "g" + pin[1:], "０" + pin[1:],
    ):
        reject(raw, digest)


def test_attempts_require_a_plain_list_of_exact_pairs():
    pair = (ATTEMPT_RAW, ATTEMPT_PIN)
    for invalid in (
        None, {}, pair, (pair,), iter([pair]), _Pairs([pair]),
        [None], [list(pair)], [_Pair(pair)], [()], [(ATTEMPT_RAW,)], [(*pair, None)],
        [(ATTEMPT_PIN, ATTEMPT_RAW)], [ATTEMPT_RAW, ATTEMPT_PIN],
    ):
        with pytest.raises(ValueError):
            replication_report(PLAN_RAW, PLAN_PIN, invalid)
