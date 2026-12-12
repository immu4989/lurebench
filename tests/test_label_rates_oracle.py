"""Independent literal-world oracle for conditional reference-rate differences.

Only the public calculator is imported from production code. The oracle assigns
one literal reference to each case, replaces each pending slot by each of four
literal outcomes, and counts the resulting same-class slots for both systems.
It never sorts contributions, uses prefixes, or derives pending-bound equations.
Fraction chooses exact extrema; the returned endpoint keeps its unreduced counts.
Exhaustive grids are deliberately small; large admission limits use literal facts.
"""

import builtins
import io
import os
import socket
from copy import deepcopy
from fractions import Fraction
from functools import lru_cache
from itertools import permutations, product
from pathlib import Path

import pytest

from lurebench.label_rates_math import compute_label_rates

STATES = ("positive", "negative", "abstained", "error", "pending")
REFERENCES = ((0,), (1,), (0, 1))
SYSTEMS = ("baseline", "candidate")
METRICS = (
    ("false_positive_response", 0, "positive"),
    ("false_negative_response", 1, "negative"),
    ("benign_no_decision", 0, "no_decision"),
    ("fraud_no_decision", 1, "no_decision"),
)


def _counts(slots):
    return {state: slots.count(state) for state in STATES}


def _case(identifier, baseline, candidate, allowed=(0, 1), original=0):
    return {
        "id": identifier,
        "original_label": original,
        "allowed_labels": list(allowed),
        "baseline": _counts(baseline),
        "candidate": _counts(candidate),
    }


def _slots(counts):
    return tuple(state for state in STATES for _ in range(counts[state]))


@lru_cache(maxsize=256)
def _completions(slots):
    worlds = []
    for replacement in product(STATES[:-1], repeat=slots.count("pending")):
        replacement = iter(replacement)
        worlds.append(tuple(next(replacement) if slot == "pending" else slot for slot in slots))
    return tuple(worlds)


def _rate_vector(labels, baseline, candidate):
    """Score one actual world, with undefined classes represented only by None."""
    rates = []
    for _, reference, outcome in METRICS:
        members = [index for index, label in enumerate(labels) if label == reference]
        denominator = sum(len(baseline[index]) for index in members)
        if denominator == 0:
            rates.append(None)
            continue
        matches = (STATES[2:] if outcome == "no_decision" else (outcome,))
        left = sum(slot in matches for index in members for slot in baseline[index])
        right = sum(slot in matches for index in members for slot in candidate[index])
        rates.append((right - left, denominator))
    return tuple(rates)


def _joint_vectors(cases, complete):
    """Enumerate complete cohort worlds, retaining jointly attainable vectors."""
    slots = tuple(_slots(case[side]) for side in SYSTEMS for case in cases)
    choices = tuple(_completions(row) if complete else (row,) for row in slots)
    vectors = set()
    for labels in product(*(case["allowed_labels"] for case in cases)):
        for world in product(*choices):
            vectors.add(_rate_vector(labels, world[:len(cases)], world[len(cases):]))
    return vectors


def _endpoint(pair):
    return None if pair is None else {"numerator": pair[0], "denominator": pair[1]}


def _interval(pairs):
    defined = {pair for pair in pairs if pair is not None}
    if not defined:
        return {"lower": None, "upper": None, "direction": "undefined"}
    # Compare actual fractions, then minimize denominator on either extremum.
    lower = min(defined, key=lambda pair: (Fraction(*pair), pair[1]))
    upper = min(defined, key=lambda pair: (-Fraction(*pair), pair[1]))
    values = {Fraction(*pair) for pair in defined}
    direction = (
        "unchanged" if values == {0} else
        "increased" if all(value > 0 for value in values) else
        "decreased" if all(value < 0 for value in values) else "unresolved"
    )
    return {"lower": _endpoint(lower), "upper": _endpoint(upper), "direction": direction}


def _oracle(cases):
    observed = _joint_vectors(cases, complete=False)
    completion = _joint_vectors(cases, complete=True)
    original = _rate_vector(
        tuple(case["original_label"] for case in cases),
        tuple(_slots(case["baseline"]) for case in cases),
        tuple(_slots(case["candidate"]) for case in cases),
    )
    metrics = {}
    for index, (key, reference, outcome) in enumerate(METRICS):
        # Presence is established from literal assignments, not endpoint signs.
        assignments = [vector[index] for vector in observed]
        presence = (
            "always_absent" if all(pair is None for pair in assignments) else
            "sometimes_absent" if any(pair is None for pair in assignments) else
            "always_present"
        )
        metrics[key] = {
            "reference_label": reference,
            "outcome": outcome,
            "class_records": {
                "required": sum(case["allowed_labels"] == [reference] for case in cases),
                "optional": sum(case["allowed_labels"] == [0, 1] for case in cases),
                "excluded": sum(case["allowed_labels"] == [1 - reference] for case in cases),
            },
            "class_presence": presence,
            "original": _endpoint(original[index]),
            "observed": _interval(vector[index] for vector in observed),
            "completion": _interval(vector[index] for vector in completion),
        }
    trials = sum(cases[0]["baseline"].values())
    return {
        "schema": "lurebench-label-rates-analysis-v1",
        "records": len(cases),
        "trials_per_record": trials,
        "total_observations_per_system": len(cases) * trials,
        "denominator_policy": "all_scheduled_slots_in_nonempty_reference_class",
        "metrics": metrics,
    }


def _assert_exact(actual, expected):
    # Equality alone accepts bool and float in place of contract integers.
    assert type(actual) is type(expected)
    assert actual == expected
    if isinstance(expected, dict):
        for key in expected:
            _assert_exact(actual[key], expected[key])
    elif isinstance(expected, list):
        for left, right in zip(actual, expected, strict=True):
            _assert_exact(left, right)


def _check(cases):
    before = deepcopy(cases)
    actual = compute_label_rates(cases)
    _assert_exact(cases, before)
    _assert_exact(actual, _oracle(before))
    assert list(actual["metrics"]) == [key for key, _, _ in METRICS]
    for metric in actual["metrics"].values():
        for stage in ("observed", "completion"):
            for side in ("lower", "upper"):
                endpoint = metric[stage][side]
                if endpoint is not None:
                    assert abs(endpoint["numerator"]) <= endpoint["denominator"] <= 50_000
                    assert endpoint["denominator"] % actual["trials_per_record"] == 0
        if all(case[side]["pending"] == 0 for case in cases for side in SYSTEMS):
            assert metric["completion"] == metric["observed"]
    return actual


@pytest.mark.parametrize("trials", (1, 2))
@pytest.mark.parametrize("allowed", REFERENCES)
@pytest.mark.parametrize("original", (0, 1))
def test_every_single_case_literal_grid(trials, allowed, original):
    # 3,900 inputs: every ordered grid, allowed set, and original label.
    for baseline, candidate in product(product(STATES, repeat=trials), repeat=2):
        _check([_case("single", baseline, candidate, allowed, original)])


@pytest.mark.parametrize("allowed", tuple(product(REFERENCES, repeat=2)))
@pytest.mark.parametrize("originals", tuple(product((0, 1), repeat=2)))
def test_every_two_case_one_trial_literal_grid(allowed, originals):
    # 22,500 cohorts, including four independent pending slots in the last grid.
    for left_a, right_a, left_b, right_b in product(STATES, repeat=4):
        _check([
            _case("z-first", (left_a,), (right_a,), allowed[0], originals[0]),
            _case("a-second", (left_b,), (right_b,), allowed[1], originals[1]),
        ])


@pytest.mark.parametrize("allowed", tuple(product(REFERENCES, repeat=3)))
def test_three_case_class_membership_and_pending_worlds(allowed):
    _check([
        _case("a", ("positive", "pending"), ("negative", "error"), allowed[0], 1),
        _case("b", ("error", "abstained"), ("positive", "pending"), allowed[1], 0),
        _case("c", ("pending", "negative"), ("abstained", "pending"), allowed[2], 1),
    ])


def test_membership_and_numerator_cannot_be_extremized_independently():
    report = _check([
        _case("required", ("positive", "negative"), ("negative",) * 2, (0,)),
        _case("optional-minus", ("positive",) * 2, ("negative",) * 2),
        _case("optional-plus", ("negative",) * 2, ("positive",) * 2),
    ])
    expected = {
        "lower": {"numerator": -3, "denominator": 4},
        "upper": {"numerator": 1, "denominator": 4},
        "direction": "unresolved",
    }
    assert report["metrics"]["false_positive_response"]["observed"] == expected


@pytest.mark.parametrize("required", (0, 1, 2))
@pytest.mark.parametrize("delta", (-1, 0, 1))
def test_equal_rational_values_choose_fewest_slots_without_reduction(required, delta):
    baseline = ("positive", "negative") if delta < 0 else ("negative",) * 2
    candidate = ("positive", "negative") if delta > 0 else ("negative",) * 2
    cases = [
        _case(str(index), baseline, candidate, (0,) if index < required else (0, 1))
        for index in range(required + 3)
    ]
    metric = _check(cases)["metrics"]["false_positive_response"]
    selected = max(required, 1)
    endpoint = {"numerator": delta * selected, "denominator": 2 * selected}
    for stage in ("observed", "completion"):
        assert metric[stage]["lower"] == metric[stage]["upper"] == endpoint
    assert metric["original"] == {"numerator": delta * len(cases), "denominator": 2 * len(cases)}


@pytest.mark.parametrize("reference", (0, 1))
def test_empty_class_is_undefined_even_if_original_class_exists(reference):
    report = _check([
        _case("excluded", ("negative", "pending"), ("positive", "error"),
              (1 - reference,), reference),
    ])
    for key, label, _ in METRICS:
        if label == reference:
            metric = report["metrics"][key]
            assert metric["class_presence"] == "always_absent"
            assert metric["original"] is not None
            assert metric["observed"] == metric["completion"] == {
                "lower": None, "upper": None, "direction": "undefined",
            }


def test_original_uses_stored_labels_not_allowed_labels_or_completions():
    report = _check([
        _case("now-benign", ("negative", "pending"), ("positive", "positive"), (0,), 1),
        _case("now-fraud", ("positive", "positive"), ("negative", "pending"), (1,), 0),
    ])
    fp = report["metrics"]["false_positive_response"]
    assert fp["original"] == {"numerator": -2, "denominator": 2}
    assert fp["observed"]["lower"] == fp["observed"]["upper"] == {
        "numerator": 2, "denominator": 2,
    }
    assert report["metrics"]["benign_no_decision"]["original"] == {
        "numerator": 1, "denominator": 2,
    }
    undefined_original = _check([
        _case("stored-fraud", ("negative",), ("positive",), (0,), 1),
    ])["metrics"]["false_positive_response"]
    assert undefined_original["class_presence"] == "always_present"
    assert undefined_original["original"] is None


def test_conditional_class_extrema_need_not_be_jointly_defined():
    cases = [_case("ambiguous", ("negative",) * 2, ("positive",) * 2)]
    report = _check(cases)
    fp = report["metrics"]["false_positive_response"]
    fn = report["metrics"]["false_negative_response"]
    assert fp["class_presence"] == fn["class_presence"] == "sometimes_absent"
    assert fp["observed"]["lower"] == fp["observed"]["upper"] == {
        "numerator": 2, "denominator": 2,
    }
    assert fn["observed"]["lower"] == fn["observed"]["upper"] == {
        "numerator": -2, "denominator": 2,
    }
    assert fp["observed"]["direction"] == "increased"
    assert fn["observed"]["direction"] == "decreased"
    assert all(vector[0] is None or vector[1] is None for vector in _joint_vectors(cases, False))


@pytest.mark.parametrize("reference,response,no_decision", [
    (0, "false_positive_response", "benign_no_decision"),
    (1, "false_negative_response", "fraud_no_decision"),
])
def test_completion_extrema_for_response_and_no_decision_are_marginal(
    reference, response, no_decision,
):
    cases = [_case("one-pending", ("error",), ("pending",), (reference,), reference)]
    report = _check(cases)
    response_bound = report["metrics"][response]["completion"]
    no_decision_bound = report["metrics"][no_decision]["completion"]
    assert response_bound["upper"] == {"numerator": 1, "denominator": 1}
    assert no_decision_bound["upper"] == {"numerator": 0, "denominator": 1}
    indexes = [index for index, (key, _, _) in enumerate(METRICS) if key in (response, no_decision)]
    joint = {tuple(vector[index] for index in indexes) for vector in _joint_vectors(cases, True)}
    assert ((1, 1), (0, 1)) not in joint


@pytest.mark.parametrize("reference,no_decision", [(0, "benign_no_decision"), (1, "fraud_no_decision")])
def test_abstentions_errors_and_pending_stay_in_the_scheduled_denominator(reference, no_decision):
    cases = [_case(
        "retained", ("error", "error", "abstained", "pending"),
        ("positive", "negative", "positive", "pending"), (reference,), reference,
    )]
    metric = _check(cases)["metrics"][no_decision]
    assert metric["original"] == {"numerator": -3, "denominator": 4}
    assert metric["observed"]["lower"] == metric["observed"]["upper"] == metric["original"]
    assert metric["completion"] == {
        "lower": {"numerator": -4, "denominator": 4},
        "upper": {"numerator": -2, "denominator": 4},
        "direction": "decreased",
    }


def test_equal_pending_counts_do_not_pair_system_completions():
    report = _check([_case("unpaired", ("pending",) * 2, ("pending",) * 2)])
    for metric in report["metrics"].values():
        assert metric["observed"] == {
            "lower": {"numerator": 0, "denominator": 2},
            "upper": {"numerator": 0, "denominator": 2},
            "direction": "unchanged",
        }
        assert metric["completion"] == {
            "lower": {"numerator": -2, "denominator": 2},
            "upper": {"numerator": 2, "denominator": 2},
            "direction": "unresolved",
        }


@pytest.mark.parametrize("baseline,candidate", [
    (("pending",), ("positive",)),
    (("positive",), ("pending",)),
    (("negative",), ("pending",)),
    (("pending",), ("negative",)),
])
def test_zero_touching_completion_is_unresolved(baseline, candidate):
    report = _check([_case("zero-touching", baseline, candidate)])
    metric = report["metrics"]["false_positive_response"]
    assert metric["completion"]["direction"] == "unresolved"


def _mixed_cases():
    return [
        _case("zeta", ("negative", "pending"), ("positive", "error"), (0,), 1),
        _case("alpha", ("positive", "abstained"), ("pending", "negative"), (0, 1), 0),
        _case("middle", ("error", "negative"), ("positive", "pending"), (1,), 1),
    ]


def test_case_identifier_and_mapping_permutations_preserve_rates():
    cases = _mixed_cases()
    expected = _check(cases)
    for ordering in permutations(cases):
        reordered = deepcopy(list(ordering))
        for index, case in enumerate(reordered):
            case["id"] = f"renamed-{index}"
            for side in SYSTEMS:
                case[side] = dict(reversed(tuple(case[side].items())))
        reordered = [dict(reversed(tuple(case.items()))) for case in reordered]
        assert _check(reordered) == expected


def test_system_swap_negates_intervals_and_preserves_denominator_ties():
    cases = _mixed_cases()
    before = _check(cases)
    for case in cases:
        case["baseline"], case["candidate"] = case["candidate"], case["baseline"]
    after = _check(cases)
    opposite = {"increased": "decreased", "decreased": "increased", "unchanged": "unchanged",
                "unresolved": "unresolved", "undefined": "undefined"}
    for key, _, _ in METRICS:
        left, right = before["metrics"][key], after["metrics"][key]
        for stage in ("observed", "completion"):
            assert right[stage]["direction"] == opposite[left[stage]["direction"]]
            for old_side, new_side in (("lower", "upper"), ("upper", "lower")):
                endpoint = left[stage][old_side]
                assert right[stage][new_side] == (None if endpoint is None else {
                    "numerator": -endpoint["numerator"], "denominator": endpoint["denominator"],
                })
        endpoint = left["original"]
        assert right["original"] == (None if endpoint is None else {
            "numerator": -endpoint["numerator"], "denominator": endpoint["denominator"],
        })


def test_binary_reference_and_response_flip_swaps_metric_roles():
    cases = _mixed_cases()
    before = _check(cases)
    for case in cases:
        case["original_label"] = 1 - case["original_label"]
        case["allowed_labels"] = sorted(1 - label for label in case["allowed_labels"])
        for side in SYSTEMS:
            counts = case[side]
            counts["positive"], counts["negative"] = counts["negative"], counts["positive"]
    after = _check(cases)
    for old_key, new_key in (
        ("false_positive_response", "false_negative_response"),
        ("false_negative_response", "false_positive_response"),
        ("benign_no_decision", "fraud_no_decision"),
        ("fraud_no_decision", "benign_no_decision"),
    ):
        old, new = before["metrics"][old_key], after["metrics"][new_key]
        for field in ("class_records", "class_presence", "original", "observed", "completion"):
            assert new[field] == old[field]


def test_inputs_and_repeated_results_have_no_mutable_aliases():
    cases = _mixed_cases()
    cases[1]["baseline"] = cases[0]["baseline"]
    cases[2]["allowed_labels"] = cases[1]["allowed_labels"]
    snapshot = deepcopy(cases)
    report = _check(cases)
    repeated = compute_label_rates(cases)
    assert report == repeated
    cases[0]["baseline"]["positive"] = 99
    cases[1]["allowed_labels"].clear()
    cases.reverse()
    assert report == repeated

    # Output changes must not affect another call, sibling metric or input.
    report["metrics"]["false_positive_response"]["class_records"].clear()
    report["metrics"]["false_positive_response"]["completion"]["lower"]["numerator"] = 99
    assert repeated == compute_label_rates(snapshot)
    pristine = _mixed_cases()
    before = deepcopy(pristine)
    output = _check(pristine)
    output["metrics"].clear()
    assert pristine == before


def _valid_cases():
    return [_case("valid", ("positive", "negative"), ("negative", "pending"))]


def _assert_rejected(cases):
    before = deepcopy(cases)
    with pytest.raises(ValueError):
        compute_label_rates(cases)
    _assert_exact(cases, before)


@pytest.mark.parametrize("cases", [None, False, 1, 1.0, "cases", b"cases", {}, (), []])
def test_rejects_nonlist_or_empty_cohorts(cases):
    _assert_rejected(cases)


def test_rejects_iterator_without_consuming_it():
    def forbidden_iteration():
        raise AssertionError("Input iterators must not be consumed")
        yield  # pragma: no cover

    with pytest.raises(ValueError):
        compute_label_rates(forbidden_iteration())


@pytest.mark.parametrize("row", [None, False, 0, "row", [], (), {}])
def test_rejects_nonmapping_or_empty_case(row):
    _assert_rejected([row])


@pytest.mark.parametrize("field", ("id", "original_label", "allowed_labels", "baseline", "candidate"))
def test_rejects_each_missing_case_field(field):
    cases = _valid_cases()
    del cases[0][field]
    _assert_rejected(cases)


@pytest.mark.parametrize("field", ("original", "observed", "completion", "source", "extra"))
def test_rejects_extra_case_fields(field):
    cases = _valid_cases()
    cases[0][field] = {"not": "an admitted input"}
    _assert_rejected(cases)


@pytest.mark.parametrize("identifier", [
    None, False, 0, 1.0, [], {}, "", " ", "\t", "\u2003", "x" * 257,
    "prefix\x00suffix", "prefix\nsuffix", "prefix\x1fsuffix", "prefix\x7fsuffix",
    "prefix\x80suffix", "prefix\x9fsuffix", "prefix\ud800suffix", "prefix\udfffsuffix",
])
def test_rejects_malformed_identifiers(identifier):
    cases = _valid_cases()
    cases[0]["id"] = identifier
    _assert_rejected(cases)


@pytest.mark.parametrize("identifier", ["x", "x" * 256, "café-案例", "a\u00a0b", " leading "])
def test_admits_identifier_boundaries_without_normalizing(identifier):
    cases = _valid_cases()
    cases[0]["id"] = identifier
    _check(cases)
    assert cases[0]["id"] == identifier


def test_rejects_duplicate_identifiers_without_modifying_earlier_rows():
    cases = _valid_cases() * 2
    assert cases[0] is cases[1]
    _assert_rejected(cases)


@pytest.mark.parametrize("label", [None, False, True, -1, 2, 0.0, 1.0, "0", "1", [], {}])
def test_rejects_nonliteral_original_binary_integers(label):
    cases = _valid_cases()
    cases[0]["original_label"] = label
    _assert_rejected(cases)


@pytest.mark.parametrize("labels", [
    None, False, 0, "0", (), (0,), (0, 1), {0, 1}, {0: 1}, [],
    [1, 0], [0, 0], [1, 1], [0, 1, 0], [-1], [2], [False], [True],
    [False, 1], [0, True], [0.0], [1.0], [0, 1.0], ["0"], [[0]],
])
def test_rejects_noncanonical_allowed_label_sets(labels):
    cases = _valid_cases()
    cases[0]["allowed_labels"] = labels
    _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
@pytest.mark.parametrize("counts", [None, False, 0, "counts", [], (), {}])
def test_rejects_nonmapping_or_empty_outcome_counts(side, counts):
    cases = _valid_cases()
    cases[0][side] = counts
    _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
@pytest.mark.parametrize("state", STATES)
def test_rejects_each_missing_outcome_count(side, state):
    cases = _valid_cases()
    del cases[0][side][state]
    _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
@pytest.mark.parametrize("extra", ("no_decision", "correct", "trials", "unknown"))
def test_rejects_extra_or_aggregated_outcome_counts(side, extra):
    cases = _valid_cases()
    cases[0][side][extra] = 0
    _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("value", [None, False, True, -1, 101, 10**100, 0.0, 1.0, "1", [], {}])
def test_rejects_invalid_count_types_and_ranges(side, state, value):
    cases = _valid_cases()
    cases[0][side][state] = value
    _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_rejects_nonfinite_counts_without_replacing_them(side, value):
    cases = _valid_cases()
    cases[0][side]["positive"] = value
    with pytest.raises(ValueError):
        compute_label_rates(cases)
    assert cases[0][side]["positive"] is value


def test_rejects_integer_subclasses_without_coercion():
    class UncoercibleInt(int):
        def __int__(self):
            raise AssertionError("Counts and labels must not be coerced")

    for location in ("original_label", "allowed_labels", "baseline", "candidate"):
        cases = _valid_cases()
        if location == "original_label":
            cases[0][location] = UncoercibleInt(0)
        elif location == "allowed_labels":
            cases[0][location] = [UncoercibleInt(0)]
        else:
            cases[0][location]["positive"] = UncoercibleInt(0)
        _assert_rejected(cases)


@pytest.mark.parametrize("side", SYSTEMS)
def test_rejects_zero_trial_system_even_when_shape_is_valid(side):
    cases = _valid_cases()
    cases[0][side] = _counts(())
    _assert_rejected(cases)


def test_rejects_both_zero_trial_systems():
    _assert_rejected([_case("zero", (), ())])


@pytest.mark.parametrize("side", SYSTEMS)
def test_rejects_trial_sum_over_limit_with_individually_bounded_counts(side):
    cases = [_case("too-many", ("positive",) * 100, ("negative",) * 100)]
    cases[0][side]["pending"] = 1
    _assert_rejected(cases)


def test_rejects_system_trial_count_mismatch():
    _assert_rejected([_case("mismatch", ("positive",), ("negative", "pending"))])


def test_rejects_cohort_trial_count_mismatch():
    _assert_rejected([
        _case("one", ("positive",), ("negative",)),
        _case("two", ("positive", "pending"), ("negative", "pending")),
    ])


def test_rejection_of_late_invalid_case_preserves_all_earlier_inputs():
    cases = _mixed_cases()
    cases[-1]["candidate"]["pending"] = True
    _assert_rejected(cases)


@pytest.mark.parametrize("records,trials", [(1, 1), (1, 100), (10_000, 1), (10_000, 5), (500, 100)])
def test_exact_record_trial_and_observation_limits_are_admitted(records, trials):
    # No exponential oracle at limits: every present class has the same 1 rate.
    cases = [
        _case(str(index), ("negative",) * trials, ("positive",) * trials)
        for index in range(records)
    ]
    before = deepcopy(cases)
    report = compute_label_rates(cases)
    _assert_exact(cases, before)
    assert report["records"] == records
    assert report["trials_per_record"] == trials
    assert report["total_observations_per_system"] == records * trials
    for key, _, outcome in METRICS:
        metric = report["metrics"][key]
        numerator = trials if outcome == "positive" else -trials if outcome == "negative" else 0
        endpoint = {"numerator": numerator, "denominator": trials}
        assert metric["class_records"] == {"required": 0, "optional": records, "excluded": 0}
        assert metric["class_presence"] == "sometimes_absent"
        for stage in ("observed", "completion"):
            _assert_exact(metric[stage]["lower"], endpoint)
            _assert_exact(metric[stage]["upper"], endpoint)
        if metric["reference_label"] == 0:
            assert metric["original"] == {
                "numerator": numerator * records, "denominator": trials * records,
            }
        else:
            assert metric["original"] is None


@pytest.mark.parametrize("reference", (0, 1))
def test_required_class_keeps_the_full_fifty_thousand_slot_denominator(reference):
    cases = [
        _case(str(index), ("negative",) * 100, ("positive",) * 100, (reference,), reference)
        for index in range(500)
    ]
    report = compute_label_rates(cases)
    for key, label, outcome in METRICS:
        metric = report["metrics"][key]
        if label != reference:
            assert metric["original"] is None
            assert metric["class_presence"] == "always_absent"
            continue
        numerator = 50_000 if outcome == "positive" else -50_000 if outcome == "negative" else 0
        endpoint = {"numerator": numerator, "denominator": 50_000}
        _assert_exact(metric["original"], endpoint)
        for stage in ("observed", "completion"):
            _assert_exact(metric[stage]["lower"], endpoint)
            _assert_exact(metric[stage]["upper"], endpoint)


@pytest.mark.parametrize("records,trials", [(10_001, 1), (1, 101), (501, 100), (5_001, 10)])
def test_rejects_beyond_each_work_limit(records, trials):
    cases = [
        _case(str(index), ("negative",) * trials, ("positive",) * trials)
        for index in range(records)
    ]
    _assert_rejected(cases)


def test_public_calculator_performs_no_file_network_or_console_io(monkeypatch, capsys):
    cases = _mixed_cases()
    expected = _oracle(cases)
    before = deepcopy(cases)

    def forbidden_io(*args, **kwargs):
        raise AssertionError("The pure calculator attempted external I/O")

    # Restrict the guard to the call so pytest can still capture and report.
    with monkeypatch.context() as guard:
        for target, name in (
            (builtins, "open"), (io, "open"), (os, "open"), (Path, "open"),
            (socket, "socket"), (socket, "create_connection"),
        ):
            guard.setattr(target, name, forbidden_io)
        actual = compute_label_rates(cases)
    _assert_exact(actual, expected)
    _assert_exact(cases, before)
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
