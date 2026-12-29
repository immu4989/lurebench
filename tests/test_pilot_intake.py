"""Reconcile a private review against pins kept before coordinator assembly."""

import json

import pytest
from test_pilot_replication import PLAN, _attempt, _digest, _pinned, _raw

from lurebench import pilot_review
from lurebench.pilot_replication import addendum_report, replication_report

PLAN_RAW, PLAN_PIN = _pinned(b" " + _raw(dict(PLAN, slots=200)))


def _source(slot, elapsed=None, outcome="verified"):
    return b"\t" + _raw(_attempt(slot, outcome, elapsed, plan=PLAN_RAW))


UNTIMED, FAILED = _source(1), _source(2, 5, "setup_failed")
TIMED, LATE = _source(1, 60), _source(10, 61)
ORIGINALS = [UNTIMED, FAILED, _source(7, 15)]
UPDATES = [TIMED, LATE]


def _register(originals=ORIGINALS, updates=UPDATES):
    def rows(batch):
        return [{"slot": json.loads(raw)["slot"], "attempt_sha256": _digest(raw)}
                for raw in reversed(batch)]

    return {"schema": "lure-pilot-intake-v1", "plan_sha256": PLAN_PIN,
            "attempts": rows(originals), "supplements": rows(updates)}


def _review(originals=ORIGINALS, updates=UPDATES):
    attempts = [_pinned(raw) for raw in originals]
    plan = PLAN_RAW, PLAN_PIN
    options = {}
    expected = replication_report(*plan, attempts)
    if updates:
        cutoff, pin = _pinned(_raw(expected))
        supplements = [_pinned(raw) for raw in updates]
        options = dict(cutoff_raw=cutoff, cutoff_sha256=pin, supplements=supplements)
        expected = addendum_report(*plan, attempts, cutoff, pin, supplements)
    review = _pinned(pilot_review.make_review(*plan, attempts, **options))
    assert pilot_review.replay_review(*review) == expected
    return review


@pytest.mark.parametrize("originals,updates", [
    ([], []), (ORIGINALS, []), ([], UPDATES), (ORIGINALS, UPDATES),
], ids=["empty", "ordinary", "empty-cutoff", "recovered-and-late"])
def test_unordered_source_pins_preserve_exact_replay(originals, updates):
    intake = json.dumps(_register(originals, updates), indent=2).encode() + b"\r\n"
    review = _review(originals, updates)
    result = pilot_review.check_intake(*review, *_pinned(intake))
    assert type(result) is dict
    assert _raw(result) == _raw({
        "schema": "lure-pilot-intake-check-v1", "matched": True,
        "attempts": len(originals), "supplements": len(updates),
        "report": pilot_review.replay_review(*review),
    })


def test_failure_withheld_before_cutoff_can_replay_but_cannot_reconcile():
    intake = _pinned(_raw(_register([UNTIMED, FAILED], [TIMED])))
    review = _review([UNTIMED], [TIMED])
    replay = pilot_review.replay_review(*review)
    assert replay["cutoff"]["outcomes"]["setup_failed"] == 0
    assert replay["cutoff"]["missing"] == 199
    with pytest.raises(ValueError):
        pilot_review.check_intake(*review, *intake)


def test_matching_pins_cannot_authorize_a_retry_as_a_recovered_time():
    retry = _source(2, 10)
    intake = _pinned(_raw(_register([FAILED], [retry])))
    # A legitimate late success in slot 3 is replaced by a retry of failed slot 2.
    review, _ = _review([FAILED], [_source(3, 10)])
    forged = dict(json.loads(review), supplements=[retry.decode()])
    after = replication_report(PLAN_RAW, PLAN_PIN, [_pinned(retry)])
    forged["report"] = _raw(dict(json.loads(forged["report"]), supplemented=after,
                                 late_returns=0, times_supplied=1)).decode()
    with pytest.raises(ValueError):
        pilot_review.check_intake(*_pinned(_raw(forged)), *intake)


@pytest.mark.parametrize("replacement", [FAILED.strip(), _source(2, 6, "setup_failed")])
def test_valid_repinned_review_with_identical_counts_cannot_replace_a_source(replacement):
    intake = _pinned(_raw(_register([FAILED], [])))
    before = pilot_review.replay_review(*_review([FAILED], []))
    review = _review([replacement], [])
    after = pilot_review.replay_review(*review)
    assert before != after and after == dict(before, evidence_sha256=after["evidence_sha256"])
    with pytest.raises(ValueError):
        pilot_review.check_intake(*review, *intake)


def test_phases_are_distinct_even_with_the_same_union_and_batch_sizes():
    review = _review()
    for intake in (
        _register([UNTIMED, LATE, ORIGINALS[2]], [TIMED, FAILED]),
        _register([TIMED, *ORIGINALS[1:]], [UNTIMED, LATE]),
    ):
        with pytest.raises(ValueError):
            pilot_review.check_intake(*review, *_pinned(_raw(intake)))


@pytest.mark.parametrize("batch", ["attempts", "supplements"])
def test_exact_slot_pin_pairs_unique_per_batch(batch):
    review = _review()
    intake = _register()
    first, *middle, one = intake[batch]
    swapped = [dict(first, slot=1), *middle, dict(one, slot=first["slot"])]
    for rows in (
        None, {}, [first, *middle], [*intake[batch], first], swapped,
        [*intake[batch], {"slot": 3, "attempt_sha256": _digest(_source(3))}],
        [first, *middle, dict(one, attempt_sha256=first["attempt_sha256"])],
    ):
        with pytest.raises(ValueError):
            pilot_review.check_intake(*review, *_pinned(_raw({**intake, batch: rows})))
    for row in (
        None, [], {"slot": 1}, {"attempt_sha256": one["attempt_sha256"]}, dict(one, path="x"),
        *(dict(one, slot=v) for v in (True, 1.0, "1", 0, -1, 3, 201, None, [], {}, first["slot"])),
        *(dict(one, attempt_sha256=v) for v in (None, [], 1, one["attempt_sha256"].upper())),
    ):
        bad = {**intake, batch: [first, *middle, row]}
        with pytest.raises(ValueError):
            pilot_review.check_intake(*review, *_pinned(_raw(bad)))


def test_both_external_pins_bind_exact_bytes_and_review_still_requires_replay():
    review, pin = _review()
    raw, digest = _pinned(_raw(_register()))
    for bad in (None, bytearray(raw), raw.decode(), raw + b" "):
        with pytest.raises(ValueError):
            pilot_review.check_intake(review, pin, bad, digest)
    for bad in (None, digest.encode(), digest.upper(), digest + "\n", digest[:-1], pin):
        with pytest.raises(ValueError):
            pilot_review.check_intake(review, pin, raw, bad)
    forged = _raw(dict(json.loads(review), report="{}\n"))
    for pair in ((review, digest), _pinned(forged), _pinned(review + b" ")):
        with pytest.raises(ValueError):
            pilot_review.check_intake(*pair, raw, digest)


def test_repinned_intake_is_one_strict_utf8_object_with_closed_fields():
    review = _review()
    intake = _register()
    raw = _raw(intake)
    for bad in (
        b"", b"[]", b"null", raw + raw, b"\xff" + raw, b"\xef\xbb\xbf" + raw,
        raw.decode().encode("utf-16"), raw.replace(b'"slot":1}', b'"slot":NaN}'),
        raw.replace(b'"slot":1}', br'"slot":1,"\u0073lot":1}'),
        raw.replace(b'"schema":', br'"schema":null,"\u0073chema":'),
        _raw(dict(intake, schema="lure-pilot-intake-v2")), _raw(dict(intake, notes=None)),
        _raw(dict(intake, plan_sha256=_digest(PLAN_RAW.strip()))),
        *(_raw({k: v for k, v in intake.items() if k != key}) for key in intake),
    ):
        with pytest.raises(ValueError):
            pilot_review.check_intake(*review, *_pinned(bad))


def test_private_errors_do_not_echo_sources_or_pins(capsys, caplog):
    review = _review()
    marker = "PRIVATE_SYNTHETIC_CANARY"
    for value in (marker, "a" * 64):
        intake = _register()
        intake["attempts"][0]["attempt_sha256"] = value
        raw, pin = _pinned(_raw(intake))
        with pytest.raises(ValueError) as error:
            pilot_review.check_intake(*review, raw, pin)
        for secret in (value, pin, review[1], PLAN_PIN, PLAN["study_id"], _digest(ORIGINALS[2])):
            assert secret not in repr(error.value) + caplog.text
        assert capsys.readouterr() == ("", "")


def test_inclusive_wire_limit_and_two_full_batches_of_recovered_times():
    originals = [_source(i) for i in range(1, 201)]
    updates = [_source(i, i) for i in range(1, 201)]
    intake = _register(originals, updates)
    raw = _raw(intake).ljust(65_536)
    review = _review(originals, updates)
    result = pilot_review.check_intake(*review, *_pinned(raw))
    assert result["attempts"] == result["supplements"] == result["report"]["times_supplied"] == 200
    with pytest.raises(ValueError):
        pilot_review.check_intake(*review, *_pinned(raw + b" "))
    for batch in ("attempts", "supplements"):
        rows = intake[batch]
        bad = _raw({**intake, batch: [*rows, rows[0]]})
        assert len(bad) < 65_536
        with pytest.raises(ValueError):
            pilot_review.check_intake(*review, *_pinned(bad))
