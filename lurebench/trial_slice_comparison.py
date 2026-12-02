"""Source-reconstructed group changes on the same declared finite trial grid.

No joining different cohorts, inferred groups, trialwise randomization, causal
claims or deployment decision. Improvements never cancel worsened-case counts.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .trial_comparison import CHANGES, FEATURES, STATES, _count_summary, _features, compare_trials
from .trial_slices import _membership, evaluate_trial_slices
from .trials import MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES, _decode

SCHEMA = "lurebench-trial-slice-comparison-v1"
MAX_REPORT_BYTES = 16 * 1024 * 1024
SOURCE_NAMES = ("dataset", "baseline_plan", "baseline_outcomes", "baseline_slices",
                "candidate_plan", "candidate_outcomes", "candidate_slices")
CHANGE_FIELDS = ("case_changes", "by_expected_class", "pattern_transitions", "count_change_summary",
                 "count_changes_by_expected_class")
LIMITATIONS = [
    "finite_same_case_same_partition_comparison_not_population_or_causal_inference",
    "same_declared_task_threshold_trial_count_not_proof_of_matched_execution",
    "trial_ordinals_are_not_paired_randomness_or_independent_attempts",
    "case_changes_overlap_and_worsened_cases_are_not_cancelled_by_recoveries",
    "count_directions_describe_marginal_pending_completion_bounds_not_significance",
    "empty_groups_and_unclassified_attributes_remain_visible_not_evidence_of_no_harm",
    "group_definitions_labels_and_execution_are_supplied_not_authenticated",
    "declared_values_counts_contexts_and_hashes_are_sensitive_not_anonymized",
    "no_group_inference_suppression_winner_selection_or_fairness_certification",
    "quiescent_trusted_inputs_not_atomic_capture_or_hostile_filesystem_safety",
    "matching_replay_or_complete_coverage_is_not_a_deployment_pass",
]


def _capture(paths):
    return {name: read_regular_file(path, maximum=(MAX_DATASET_BYTES if name == "dataset" else
                MAX_OUTCOMES_BYTES if name.endswith("_outcomes") else MAX_PLAN_BYTES),
                label="trial slice comparison input") for name, path in paths.items()}


def _changes(cases):
    totals = dict.fromkeys(CHANGES, 0)
    by_class = {name: {"cases": 0, **dict.fromkeys(CHANGES, 0)} for name in ("negative", "positive")}
    transitions = {feature: {state: dict.fromkeys(STATES, 0) for state in STATES} for feature in FEATURES}
    counts = _count_summary()
    counts_by_class = {name: {"cases": 0, "directions": _count_summary()} for name in ("negative", "positive")}
    for case in cases:  # Produced by the source-validated v2 comparator, never loaded from a report.
        label = "positive" if case["expected_label"] else "negative"
        by_class[label]["cases"] += 1
        counts_by_class[label]["cases"] += 1
        for change in case["changes"]:
            totals[change] += 1
            by_class[label][change] += 1
        before, after = _features(case["baseline"]), _features(case["candidate"])
        for feature in FEATURES:
            transitions[feature][before[feature]][after[feature]] += 1
        for metric, detail in case["count_changes"].items():
            counts[metric][detail["direction"]] += 1
            counts_by_class[label]["directions"][metric][detail["direction"]] += 1
    return {"case_changes": totals, "by_expected_class": by_class,
            "pattern_transitions": transitions, "count_change_summary": counts,
            "count_changes_by_expected_class": counts_by_class}


def _state(before, after):
    if before == after == "no_records":
        return "no_records"
    return ("incomplete" if "incomplete" in (before, after) else
            "completed_with_errors" if "completed_with_errors" in (before, after) else "completed")


def compare_trial_slices(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                         candidate_plan, candidate_outcomes, candidate_slices):
    paths = dict(zip(SOURCE_NAMES, map(Path, (dataset, baseline_plan, baseline_outcomes, baseline_slices,
                     candidate_plan, candidate_outcomes, candidate_slices)), strict=True))
    raw = _capture(paths)
    with tempfile.TemporaryDirectory(prefix="lure-trial-slice-comparison-") as temporary:
        staged = {name: Path(temporary) / name for name in paths}
        for name, payload in raw.items():
            _write_new(staged[name], payload)
        baseline = evaluate_trial_slices(staged["dataset"], staged["baseline_plan"],
                                          staged["baseline_slices"], staged["baseline_outcomes"])
        candidate = evaluate_trial_slices(staged["dataset"], staged["candidate_plan"],
                                           staged["candidate_slices"], staged["candidate_outcomes"])
        left = _decode(raw["baseline_slices"])
        right = _decode(raw["candidate_slices"])
        if left["field"] != right["field"] or left["values"] != right["values"]:
            raise ValueError("trial slice comparison requires the same ordered declared partition")
        compared = compare_trials(staged["dataset"], staged["baseline_plan"], staged["baseline_outcomes"],
                                  staged["candidate_plan"], staged["candidate_outcomes"], count_changes=True)
    membership = _membership(raw["dataset"], left["field"], left["values"])
    case_groups = {(group["kind"], group["value"]): [] for group in baseline["groups"]}
    for case in compared["cases"]:
        case_groups[membership[case["id"]]].append(case)
    groups = []
    for before, after in zip(baseline["groups"], candidate["groups"], strict=True):
        key = before["kind"], before["value"]
        if key != (after["kind"], after["value"]) or before["study"] != after["study"]:
            raise ValueError("trial slice comparison group membership differs")
        groups.append({"kind": key[0], "value": key[1], "study": before["study"],
            "state": _state(before["state"], after["state"]),
            "baseline": {name: before[name] for name in ("state", "attempts", "case_reliability")},
            "candidate": {name: after[name] for name in ("state", "attempts", "case_reliability")},
            **_changes(case_groups[key])})
    if baseline["coverage"] != candidate["coverage"]:
        raise ValueError("trial slice comparison coverage differs")
    result = {"schema": SCHEMA, "state": compared["state"], "task": compared["task"],
        "threshold": compared["threshold"], "pairing": "same_cases_and_partition_not_trialwise_randomization",
        "field": left["field"], "sources": {name + "_sha256": _sha(value) for name, value in raw.items()},
        "coverage": baseline["coverage"], "groups": groups,
        "overall": {name: compared[name] for name in ("study", "baseline", "candidate", *CHANGE_FIELDS)},
        "limitations": list(LIMITATIONS)}
    if _capture(paths) != raw:
        raise ValueError("trial slice comparison sources changed during reconstruction")
    if len(_json_bytes(result)) > MAX_REPORT_BYTES:
        raise ValueError("trial slice comparison exceeds its report byte limit")
    return result


def write_trial_slice_comparison(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                                 candidate_plan, candidate_outcomes, candidate_slices, output):
    result = compare_trial_slices(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                                  candidate_plan, candidate_outcomes, candidate_slices)
    _write_new(Path(output), _json_bytes(result))
    return result


def verify_trial_slice_comparison(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                                  candidate_plan, candidate_outcomes, candidate_slices, report):
    raw = read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial slice comparison")
    expected = compare_trial_slices(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                                    candidate_plan, candidate_outcomes, candidate_slices)
    if read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial slice comparison") != raw:
        raise ValueError("trial slice comparison changed during verification")
    return {"schema": "lurebench-trial-slice-comparison-verification-v1",
            "matches_replay": raw == _json_bytes(expected), "replayed_state": expected["state"],
            "sources": expected["sources"], "supplied_report_sha256": _sha(raw),
            "limitations": ["same_implementation_reproduction_not_independent_authentication",
                            "matching_replay_is_not_a_performance_or_coverage_pass"]}
