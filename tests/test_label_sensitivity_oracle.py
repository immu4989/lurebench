"""Finite, independent enumeration for the frozen reference-label contract.

Only the public calculator is imported from the producer. The oracle scores
literal trial outcomes and enumerates every allowed reference and pending-slot
replacement; it does not reproduce the producer's pending-bound equations.
The exhaustive grids are deliberately limited to four total trial slots.
"""

from copy import deepcopy
from functools import lru_cache
from itertools import permutations, product

import pytest

from lurebench.label_sensitivity_math import compute_label_sensitivity

STATES = ("positive", "negative", "abstained", "error", "pending")
REFERENCES = ((0,), (1,), (0, 1))
SIDES = ("baseline", "candidate")
METRICS = ("correct", "wrong")


def _counts(slots):
    return {state: slots.count(state) for state in STATES}


def _case(identifier, baseline, candidate, allowed=(0, 1), original=1):
    return {
        "id": identifier,
        "original_label": original,
        "allowed_labels": list(allowed),
        "baseline": _counts(baseline),
        "candidate": _counts(candidate),
    }


def _slots(counts):
    return tuple(state for state in STATES for _ in range(counts[state]))


def _grade(slots, reference):
    correct = wrong = 0
    for outcome in slots:
        if outcome == "positive":
            prediction = 1
        elif outcome == "negative":
            prediction = 0
        else:
            continue
        if prediction == reference:
            correct += 1
        else:
            wrong += 1
    return correct, wrong


def _completions(slots):
    for replacements in product(STATES[:-1], repeat=slots.count("pending")):
        replacements = iter(replacements)
        yield tuple(next(replacements) if slot == "pending" else slot for slot in slots)


@lru_cache(maxsize=4096)
def _attainable(baseline, candidate, references, complete):
    """Retain jointly attainable pairs, not just independently derived bounds."""
    baseline_grids = tuple(_completions(baseline)) if complete else (baseline,)
    candidate_grids = tuple(_completions(candidate)) if complete else (candidate,)
    deltas = set()
    for reference in references:
        # The same reference grades both systems and every slot of this case.
        for left, right in product(baseline_grids, candidate_grids):
            left_correct, left_wrong = _grade(left, reference)
            right_correct, right_wrong = _grade(right, reference)
            deltas.add((right_correct - left_correct, right_wrong - left_wrong))
    return frozenset(deltas)


def _interval(values):
    values = set(values)
    if values == {0}:
        direction = "unchanged"
    elif all(value > 0 for value in values):
        direction = "increased"
    elif all(value < 0 for value in values):
        direction = "decreased"
    else:
        direction = "unresolved"
    return {"lower": min(values), "upper": max(values), "direction": direction}


def _bounds(pairs):
    return {metric: _interval(pair[index] for pair in pairs)
            for index, metric in enumerate(METRICS)}


def _joint_totals(choices):
    # Enumerate cohort realizations rather than summing per-case endpoints.
    return {
        (sum(pair[0] for pair in realization), sum(pair[1] for pair in realization))
        for realization in product(*choices)
    }


def _oracle(cases):
    expected_cases = []
    observed_choices = []
    completion_choices = []
    original_totals = {metric: 0 for metric in METRICS}
    for case in cases:
        left = _slots(case["baseline"])
        right = _slots(case["candidate"])
        allowed = tuple(case["allowed_labels"])
        original_pair, = _attainable(left, right, (case["original_label"],), False)
        observed_pairs = _attainable(left, right, allowed, False)
        completion_pairs = _attainable(left, right, allowed, True)
        observed_choices.append(observed_pairs)
        completion_choices.append(completion_pairs)
        expected_case = deepcopy(case)
        expected_case["original"] = dict(zip(METRICS, original_pair, strict=True))
        expected_case["observed"] = _bounds(observed_pairs)
        expected_case["completion"] = _bounds(completion_pairs)
        expected_cases.append(expected_case)
        for metric in METRICS:
            original_totals[metric] += expected_case["original"][metric]
    trials = sum(cases[0]["baseline"].values())
    return {
        "schema": "lurebench-label-sensitivity-analysis-v1",
        "records": len(cases),
        "trials_per_record": trials,
        "total_observations_per_system": len(cases) * trials,
        "outcomes": {
            side: {state: sum(case[side][state] for case in cases) for state in STATES}
            for side in SIDES
        },
        "original": original_totals,
        "observed": _bounds(_joint_totals(observed_choices)),
        "completion": _bounds(_joint_totals(completion_choices)),
        "cases": expected_cases,
    }


def _assert_types(actual, expected):
    # Dict equality alone would silently admit 1.0 and True as integer counts.
    assert type(actual) is type(expected)
    if isinstance(expected, dict):
        for key in expected:
            _assert_types(actual[key], expected[key])
    elif isinstance(expected, list):
        for left, right in zip(actual, expected, strict=True):
            _assert_types(left, right)


def _assert_conservation(report):
    for node in [*report["cases"], report]:
        counts = node["outcomes"] if node is report else node
        slots = (report["total_observations_per_system"] if node is report
                 else report["trials_per_record"])
        assert sum(counts["baseline"].values()) == slots
        assert sum(counts["candidate"].values()) == slots
        scored_delta = sum(counts["candidate"][state] - counts["baseline"][state]
                           for state in ("positive", "negative"))
        assert node["original"]["correct"] + node["original"]["wrong"] == scored_delta
        # At any fixed reference, correct + wrong is the scored-count delta.
        observed = node["observed"]
        assert observed["correct"]["lower"] + observed["wrong"]["upper"] == scored_delta
        assert observed["correct"]["upper"] + observed["wrong"]["lower"] == scored_delta
        for metric in METRICS:
            assert node["completion"][metric]["lower"] <= observed[metric]["lower"]
            assert node["completion"][metric]["upper"] >= observed[metric]["upper"]
        if counts["baseline"]["pending"] == counts["candidate"]["pending"] == 0:
            assert node["completion"] == observed


def _check(cases):
    before = deepcopy(cases)
    actual = compute_label_sensitivity(cases)
    assert cases == before
    expected = _oracle(before)
    assert actual == expected
    _assert_types(actual, expected)
    _assert_conservation(actual)
    return actual


@pytest.mark.parametrize("trials", (1, 2))
@pytest.mark.parametrize("allowed", REFERENCES)
@pytest.mark.parametrize("original", (0, 1))
def test_every_small_single_case_grid_matches_literal_oracle(trials, allowed, original):
    # 3,900 inputs total: ordered grids, both stored labels, all allowed sets.
    # Original labels intentionally need not belong to the working allowed set.
    for baseline, candidate in product(product(STATES, repeat=trials), repeat=2):
        _check([_case("case", baseline, candidate, allowed, original)])


@pytest.mark.parametrize("references", tuple(product(REFERENCES, repeat=2)))
def test_every_two_case_one_trial_grid_matches_joint_cohort_oracle(references):
    # 5,625 cohorts; references and completions vary independently across cases.
    for left_a, right_a, left_b, right_b in product(STATES, repeat=4):
        _check([
            _case("z-first", (left_a,), (right_a,), references[0], original=0),
            _case("a-second", (left_b,), (right_b,), references[1], original=1),
        ])


@pytest.mark.parametrize("slots", [
    ("positive", "positive"),
    ("negative", "negative"),
    ("positive", "negative"),
    ("abstained", "error"),
])
def test_shared_reference_does_not_invent_changes_for_identical_completed_outputs(slots):
    report = _check([_case("shared-label-trap", slots, slots)])
    zero = {metric: {"lower": 0, "upper": 0, "direction": "unchanged"}
            for metric in METRICS}
    assert report["observed"] == report["completion"] == zero


def test_disputed_opposite_predictions_use_one_reference_for_all_trials():
    report = _check([_case("opposite", ("negative",) * 2, ("positive",) * 2)])
    assert report["original"] == {"correct": 2, "wrong": -2}
    assert report["observed"] == {
        metric: {"lower": -2, "upper": 2, "direction": "unresolved"}
        for metric in METRICS
    }


def test_different_cases_are_not_forced_to_share_one_cohort_reference():
    report = _check([
        _case("first", ("negative",), ("positive",)),
        _case("second", ("positive",), ("negative",)),
    ])
    assert report["original"] == {"correct": 0, "wrong": 0}
    for metric in METRICS:
        assert report["observed"][metric] == {
            "lower": -2, "upper": 2, "direction": "unresolved",
        }


def test_identical_pending_counts_do_not_imply_paired_completions():
    report = _check([_case("unpaired", ("pending",) * 2, ("pending",) * 2)])
    for metric in METRICS:
        assert report["observed"][metric] == {
            "lower": 0, "upper": 0, "direction": "unchanged",
        }
        assert report["completion"][metric] == {
            "lower": -2, "upper": 2, "direction": "unresolved",
        }


def test_correct_and_wrong_completion_extremes_are_marginal_not_joint():
    case = _case("marginal", ("abstained",), ("pending",), allowed=(1,))
    report = _check([case])
    attainable = _attainable(("abstained",), ("pending",), (1,), True)
    assert attainable == {(0, 0), (1, 0), (0, 1)}
    for metric in METRICS:
        assert report["completion"][metric] == {
            "lower": 0, "upper": 1, "direction": "unresolved",
        }
    upper_pair = tuple(report["completion"][metric]["upper"] for metric in METRICS)
    assert upper_pair == (1, 1)
    assert upper_pair not in attainable


@pytest.mark.parametrize("baseline,candidate,allowed,bounds", [
    (("negative",), ("positive",), (1,),
     ((1, 1, "increased"), (-1, -1, "decreased"))),
    (("positive",), ("negative",), (1,),
     ((-1, -1, "decreased"), (1, 1, "increased"))),
    (("positive",), ("positive",), (0, 1),
     ((0, 0, "unchanged"), (0, 0, "unchanged"))),
    (("positive",), ("negative",), (0, 1),
     ((-1, 1, "unresolved"), (-1, 1, "unresolved"))),
    (("abstained",), ("positive",), (0, 1),
     ((0, 1, "unresolved"), (0, 1, "unresolved"))),
    (("positive",), ("error",), (0, 1),
     ((-1, 0, "unresolved"), (-1, 0, "unresolved"))),
    (("error",) * 3, ("positive", "negative", "positive"), (0, 1),
     ((1, 2, "increased"), (1, 2, "increased"))),
    (("positive", "negative", "positive"), ("abstained",) * 3, (0, 1),
     ((-2, -1, "decreased"), (-2, -1, "decreased"))),
])
def test_all_directions_include_zero_touching_and_nonpoint_intervals(
    baseline, candidate, allowed, bounds,
):
    report = _check([_case("directions", baseline, candidate, allowed)])
    for metric, (lower, upper, direction) in zip(METRICS, bounds, strict=True):
        expected = {"lower": lower, "upper": upper, "direction": direction}
        assert report["observed"][metric] == report["completion"][metric] == expected


def _mixed_cohort():
    return [
        _case("zeta", ("negative", "pending", "error"),
              ("positive", "positive", "abstained"), allowed=(0,), original=1),
        _case("alpha", ("positive", "abstained", "negative"),
              ("pending", "error", "negative"), allowed=(0, 1), original=0),
        _case("middle", ("abstained", "error", "pending"),
              ("positive", "negative", "pending"), allowed=(1,), original=0),
    ]


def test_case_and_mapping_permutations_preserve_totals_and_requested_case_order():
    cases = _mixed_cohort()
    original = _check(cases)
    by_id = {case["id"]: case for case in original["cases"]}
    for ordering in permutations(cases):
        reordered = []
        for case in ordering:
            copied = deepcopy(dict(reversed(tuple(case.items()))))
            for side in SIDES:
                copied[side] = dict(reversed(tuple(copied[side].items())))
            reordered.append(copied)
        actual = _check(reordered)
        assert actual["cases"] == [by_id[case["id"]] for case in ordering]
        assert {key: value for key, value in actual.items() if key != "cases"} == {
            key: value for key, value in original.items() if key != "cases"
        }


def test_swapping_systems_reverses_both_metric_intervals():
    cases = _mixed_cohort()
    original = _check(cases)
    swapped = deepcopy(cases)
    for case in swapped:
        case["baseline"], case["candidate"] = case["candidate"], case["baseline"]
    actual = _check(swapped)
    opposite = {"increased": "decreased", "decreased": "increased",
                "unchanged": "unchanged", "unresolved": "unresolved"}
    for before, after in zip([original, *original["cases"]],
                             [actual, *actual["cases"]], strict=True):
        for metric in METRICS:
            assert after["original"][metric] == -before["original"][metric]
            for stage in ("observed", "completion"):
                bound = before[stage][metric]
                assert after[stage][metric] == {
                    "lower": -bound["upper"],
                    "upper": -bound["lower"],
                    "direction": opposite[bound["direction"]],
                }


def test_relabeling_both_binary_predictions_and_references_preserves_metrics():
    cases = _mixed_cohort()
    original = _check(cases)
    flipped = deepcopy(cases)
    for case in flipped:
        case["original_label"] = 1 - case["original_label"]
        case["allowed_labels"] = sorted(1 - label for label in case["allowed_labels"])
        for side in SIDES:
            counts = case[side]
            counts["positive"], counts["negative"] = counts["negative"], counts["positive"]
    actual = _check(flipped)
    for before, after in zip([original, *original["cases"]],
                             [actual, *actual["cases"]], strict=True):
        for stage in ("original", "observed", "completion"):
            assert before[stage] == after[stage]


def test_admitted_input_fields_are_copied_and_never_mutated_or_aliased():
    cases = _mixed_cohort()
    # Shared caller-owned containers remain legal and must not be reused by output.
    cases[1]["baseline"] = cases[0]["baseline"]
    cases[2]["allowed_labels"] = cases[1]["allowed_labels"]
    before = deepcopy(cases)
    report = _check(cases)
    assert report == compute_label_sensitivity(cases)
    assert cases == before
    assert report["cases"] is not cases
    for source, row in zip(cases, report["cases"], strict=True):
        assert row is not source
        for field in (*SIDES, "allowed_labels"):
            assert row[field] == source[field]
            assert row[field] is not source[field]
    snapshot = deepcopy(report)
    cases[0]["baseline"]["positive"] = 99
    cases[1]["allowed_labels"].clear()
    cases.reverse()
    assert report == snapshot

    pristine = _mixed_cohort()
    before = deepcopy(pristine)
    output = _check(pristine)
    output["cases"][0]["baseline"]["positive"] = 42
    output["cases"][1]["candidate"].clear()
    output["cases"][2]["allowed_labels"].append(0)
    output["outcomes"]["baseline"]["error"] = 42
    output["cases"].reverse()
    assert pristine == before
