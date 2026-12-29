"""Independent synthetic wire examples for a private pilot review."""

import json
from hashlib import sha256

import pytest

from lurebench.pilot_review import make_review, replay_review


def _wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n"


def _digest(text):
    return sha256(text.encode()).hexdigest()


def _pin(text):
    return text.encode(), _digest(text)


# Only the envelope and reports are canonical. Preserve escapes, whitespace,
# line endings and the untimed original even after its time becomes known.
PLAN = json.dumps({
    "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
    "slots": 11, "target_seconds": 60,
}, indent=2) + "\r\n"


def _attempt(slot, seconds, manifest):
    return "\t" + json.dumps({
        "schema": "lure-pilot-attempt-v1", "plan_sha256": _digest(PLAN),
        "slot": slot, "elapsed_seconds": seconds, "manifest_sha256": manifest,
        "outcome": "verified" if manifest else "setup_failed",
    }).replace("verified", r"verifi\u0065d")


UNTIMED = _attempt(2, None, "a" * 64)
FAILED = _attempt(10, 1, None)
TIMED = _attempt(2, 60, "a" * 64)
LATE = _attempt(11, 61, "b" * 64)
SUMMARY = {
    "schema": "lure-pilot-replication-v1", "plan_sha256": _digest(PLAN),
    "evidence_sha256": _digest(f"2:{_digest(UNTIMED)}\n10:{_digest(FAILED)}\n"),
    "slots": 11, "target_seconds": 60, "reported": 2, "missing": 9,
    "outcomes": {"verified": 1, "setup_failed": 1, "run_failed": 0,
                 "verification_failed": 0, "stopped": 0},
    "verified_timing": {"within_target": 0, "over_target": 0, "unknown": 1},
    "possible_verified": {"low": 1, "high": 10},
    "possible_within_target": {"low": 0, "high": 10},
}
ORDINARY = {
    "schema": "lure-pilot-review-v1", "plan": PLAN, "attempts": [UNTIMED, FAILED],
    "cutoff": None, "supplements": [], "report": _wire(SUMMARY),
}


def _addendum(timed=TIMED, late=LATE):
    evidence = f"2:{_digest(timed)}\n10:{_digest(FAILED)}\n11:{_digest(late)}\n"
    after = dict(
        SUMMARY, evidence_sha256=_digest(evidence), reported=3, missing=8,
        outcomes=dict(SUMMARY["outcomes"], verified=2),
        verified_timing={"within_target": 1, "over_target": 1, "unknown": 0},
        possible_verified={"low": 2, "high": 10},
        possible_within_target={"low": 1, "high": 9},
    )
    report = {
        "schema": "lure-pilot-addendum-v1", "cutoff_sha256": _digest(_wire(SUMMARY)),
        "cutoff": SUMMARY, "supplemented": after, "late_returns": 1, "times_supplied": 1,
    }
    return dict(ORDINARY, cutoff=_wire(SUMMARY), supplements=[timed, late], report=_wire(report))


@pytest.mark.parametrize("doc", [ORDINARY, _addendum()], ids=["ordinary", "addendum"])
def test_exact_review_and_public_replay(doc):
    options = {}
    if doc["cutoff"]:
        raw, pin = _pin(doc["cutoff"])
        options = dict(cutoff_raw=raw, cutoff_sha256=pin, supplements=[_pin(LATE), _pin(TIMED)])
    actual = make_review(*_pin(PLAN), [_pin(FAILED), _pin(UNTIMED)], **options)
    assert type(actual) is bytes and actual == _wire(doc).encode()
    result = replay_review(*_pin(_wire(doc)))
    assert type(result) is dict and _wire(result) == doc["report"]


def test_make_requires_every_original_pin_and_all_or_none_of_the_addendum():
    attempts = [_pin(UNTIMED), _pin(FAILED)]
    raw, pin = _pin(_wire(SUMMARY))
    options = dict(cutoff_raw=raw, cutoff_sha256=pin, supplements=[_pin(TIMED)])
    with pytest.raises(ValueError):
        make_review(PLAN.encode(), pin, attempts)
    with pytest.raises(ValueError):
        make_review(*_pin(PLAN), [(FAILED.encode(), _digest(UNTIMED))])
    for key, value in options.items():
        with pytest.raises(ValueError):
            make_review(*_pin(PLAN), attempts, **{key: value})
        with pytest.raises(ValueError):
            make_review(*_pin(PLAN), attempts, **(options | {key: None}))
    for bad in (
        {"supplements": []}, dict(options, supplements=[]),
        dict(options, cutoff_sha256=_digest(PLAN)),
        dict(options, supplements=[(TIMED.encode(), _digest(UNTIMED))]),
        dict(options, supplements=[list(_pin(TIMED))]),
    ):
        with pytest.raises(ValueError):
            make_review(*_pin(PLAN), attempts, **bad)


def test_only_an_independent_lowercase_pin_of_the_entire_review_is_accepted():
    raw, pin = _pin(_wire(_addendum()))
    for bad in (None, pin.encode(), pin.upper(), pin + "\n", pin[:-1], _digest(_wire(SUMMARY))):
        with pytest.raises(ValueError):
            replay_review(raw, bad)
    # A different, internally consistent review with identical counts.
    changed = _wire(_addendum(late=LATE + " ")).encode()
    for bad in (changed, bytearray(raw), raw.decode()):
        with pytest.raises(ValueError):
            replay_review(bad, pin)


def test_repin_cannot_normalize_outer_bytes_or_duplicate_keys():
    raw = _wire(ORDINARY).encode()
    for bad in (
        raw[:-1], raw + b"\n", b" " + raw, raw + raw, b"\xff" + raw, b"[]\n",
        (json.dumps(ORDINARY, separators=(",", ":")) + "\n").encode(),
        raw.replace(b'"cutoff":null', br'"cutoff":null,"\u0063utoff":null'),
    ):
        with pytest.raises(ValueError):
            replay_review(bad, sha256(bad).hexdigest())


def _reject(doc):
    with pytest.raises(ValueError):
        replay_review(*_pin(_wire(doc)))


def test_closed_fields_types_modes_and_exact_report_text():
    for key in ORDINARY:
        _reject({k: v for k, v in ORDINARY.items() if k != key})
    for changes in (
        {"schema": "lure-pilot-review-v2"}, {"path": "plan.json"}, {"plan": "plan.json"},
        {"plan": PLAN + " "}, {"attempts": [UNTIMED, "{"]},
        {"plan": json.loads(PLAN)}, {"attempts": UNTIMED}, {"attempts": [None, FAILED]},
        {"cutoff": _wire(SUMMARY)}, {"supplements": [TIMED]}, {"supplements": None},
        {"report": SUMMARY}, {"report": _wire(SUMMARY).rstrip()},
        {"report": _wire(dict(SUMMARY, reported=2.0))}, {"report": _addendum()["report"]},
    ):
        _reject({**ORDINARY, **changes})
    doc = _addendum()
    _reject(dict(doc, cutoff=SUMMARY))
    _reject(dict(doc, cutoff=doc["cutoff"].rstrip()))
    _reject(dict(doc, report=_wire(dict(json.loads(doc["report"]), late_returns=True))))


@pytest.mark.parametrize("doc,field", [
    (ORDINARY, "attempts"), (_addendum(), "attempts"), (_addendum(), "supplements"),
])
def test_repin_cannot_hide_reordering_omission_duplication_or_byte_substitution(doc, field):
    first, last = doc[field]
    for rows in ([last, first], [first], [last], [first, first, last], [first + " ", last]):
        _reject({**doc, field: rows})


def test_recompute_even_when_the_attacker_rebuilt_both_evidence_and_review_pins():
    for timed in (
        _attempt(2, 60, "c" * 64),  # Swapped manifest, not a recovered time.
        _attempt(2, 60.0, "a" * 64),
        TIMED.replace('"slot": 2', r'"slot": 2, "\u0073lot": 2'),
    ):
        _reject(_addendum(timed=timed))
