"""Freeze synthetic desk records before the coordinator assembles a review."""

from itertools import permutations, product

import pytest
from test_pilot_replication import PLAN, PLAN_PIN, PLAN_RAW, _attempt, _pinned, _raw

from lurebench.pilot_replication import addendum_report, replication_report
from lurebench.pilot_review import check_intake, make_review, replay_review

FIRST = (
    _pinned(_raw(_attempt(1, "setup_failed", 1))),
    _pinned(_raw(_attempt(2, elapsed=60))),
    _pinned(_raw(_attempt(3, elapsed=61))),
)


def _rows(files):
    # Desk positions are assigned independently of the slot inside each file.
    return [{"slot": i, "attempt_sha256": pin} for i, (_, pin) in enumerate(files, 1)]


def _intake(plan_pin, attempts, supplements=()):
    return _pinned(_raw({
        "schema": "lure-pilot-intake-v1", "plan_sha256": plan_pin,
        "attempts": attempts, "supplements": supplements,
    }))


def _expect_match(review, intake, attempts, supplements, report):
    result = check_intake(*review, *intake)
    assert _raw(result) == _raw({
        "schema": "lure-pilot-intake-check-v1", "matched": True,
        "attempts": attempts, "supplements": supplements, "report": report,
    })


@pytest.mark.parametrize("actions", list(product(("keep", "omit", "replace"), repeat=3)))
def test_only_the_three_original_files_match(actions):
    intake = _intake(PLAN_PIN, _rows(FIRST))
    replacements = (
        _pinned(_raw(_attempt(1, elapsed=1))),  # Failure replaced by success.
        _pinned(FIRST[1][0] + b" "),  # Identical data, different file.
        _pinned(_raw(_attempt(3, elapsed=60))),  # Late changed to on time.
    )
    selected = []
    for action, source, replacement in zip(actions, FIRST, replacements, strict=True):
        if action == "keep":
            selected.append(source)
        elif action == "replace":
            selected.append(replacement)

    review = _pinned(make_review(PLAN_RAW, PLAN_PIN, selected))
    report = replay_review(*review)
    assert report["reported"] == 3 - actions.count("omit")
    if actions == ("keep", "keep", "keep"):
        _expect_match(review, intake, 3, 0, report)
    else:
        with pytest.raises(ValueError):
            check_intake(*review, *intake)


def test_permuting_rows_is_not_permuting_pins_between_slots():
    rows = _rows(FIRST)
    review = _pinned(make_review(PLAN_RAW, PLAN_PIN, list(FIRST)))
    report = replay_review(*review)
    for order in permutations(range(3)):
        intake = _intake(PLAN_PIN, [rows[i] for i in order])
        _expect_match(review, intake, 3, 0, report)
        if order != (0, 1, 2):
            swapped = _intake(PLAN_PIN, _rows(FIRST[i] for i in order))
            with pytest.raises(ValueError):
                check_intake(*review, *swapped)


def test_two_full_batches_of_originals_and_recovered_times():
    plan, pin = _pinned(_raw(dict(PLAN, slots=200)))
    slots = range(1, 201)
    first = [_pinned(_raw(_attempt(i, plan=plan))) for i in slots]
    timed = [_pinned(_raw(_attempt(i, elapsed=i, plan=plan))) for i in slots]
    intake = _intake(pin, _rows(first), _rows(timed)[::-1])
    cutoff, digest = _pinned(_raw(replication_report(plan, pin, first)))
    report = addendum_report(plan, pin, first, cutoff, digest, timed)
    review = make_review(
        plan, pin, first, cutoff_raw=cutoff, cutoff_sha256=digest, supplements=timed,
    )
    _expect_match(_pinned(review), intake, 200, 200, report)
