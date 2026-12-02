"""Case-preserving comparison of two finite repeated-trial grids.

Descriptive source reconstruction only. Trial ordinals are not paired across
runs; recovered cases never cancel newly observed adverse case patterns.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .trials import (
    MAX_OUTCOMES_BYTES,
    MAX_PLAN_BYTES,
    _case_bounds,
    _decode,
    _load_dataset,
    evaluate_trials,
)

SCHEMA = "lurebench-trial-comparison-v1"
COUNT_SCHEMA = "lurebench-trial-comparison-v2"
MAX_REPORT_BYTES = 16 * 1024 * 1024
COUNT_METRICS = ("correct", "wrong", "abstained", "error", "no_decision")
COUNT_DIRECTIONS = ("increased", "decreased", "unchanged", "unresolved")
COUNT_LIMITATIONS = [
    "count_change_bounds_cover_pending_completions_not_sampling_uncertainty",
    "count_change_bounds_are_marginal_not_jointly_attainable_across_metrics",
    "count_change_directions_are_descriptive_not_universal_benefit_or_harm",
]
STATES = ("absent", "present", "unresolved")
FEATURES = ("all_trials_correct_response", "all_trials_scored", "any_wrong_response",
            "any_no_decision", "decision_flip")
CHANGES = ("lost_all_trials_correct", "gained_all_trials_correct", "new_any_wrong_response",
           "removed_any_wrong_response", "new_any_no_decision", "removed_any_no_decision",
           "new_decision_flip", "removed_decision_flip", "unresolved_pattern_comparison")
LIMITATIONS = [
    "finite_same_case_grids_not_future_reliability_causal_effect_or_significance",
    "trial_ordinals_not_paired_randomness_or_proof_of_independent_attempts",
    "pending_feature_states_remain_unresolved_not_imputed_or_dropped",
    "case_change_categories_overlap_recoveries_do_not_cancel_new_adverse_patterns",
    "abstention_is_a_no_decision_not_a_universal_operational_failure",
    "same_threshold_not_proof_of_calibration_or_matched_execution_conditions",
    "scores_labels_configuration_and_preregistration_are_not_authenticated",
    "case_ids_labels_contexts_and_hashes_can_be_sensitive_not_anonymized",
    "private_snapshots_not_encryption_atomic_capture_or_hostile_filesystem_safety",
    "matching_replay_or_complete_accounting_is_not_a_deployment_pass",
]


def _capture(paths):
    return {name: read_regular_file(path, maximum=(MAX_DATASET_BYTES if name == "dataset"
                else MAX_PLAN_BYTES if name.endswith("plan") else MAX_OUTCOMES_BYTES),
                label="trial comparison input") for name, path in paths.items()}


def _counts(records, rows, task, threshold):
    truths = {r.id: r.label if task == "fraud" else int(r.source == "ai") for r in records}
    counts = {r.id: dict.fromkeys(("correct", "wrong", "abstained", "error", "pending"), 0)
              for r in records}
    for row in rows:  # The shared evaluator has already admitted every row and coordinate.
        category = row["status"]
        if category == "scored":
            category = "correct" if int(row["score"] >= threshold) == truths[row["id"]] else "wrong"
        counts[row["id"]][category] += 1
    return truths, counts


def _features(counts):
    bounds = _case_bounds(correct=counts["correct"], wrong=counts["wrong"],
                          no_decision=counts["abstained"] + counts["error"], pending=counts["pending"])
    return {key: "present" if lower else "absent" if not upper else "unresolved"
            for key, (lower, upper) in bounds.items()}


def _count_changes(before, after):
    """Sharp marginal candidate-minus-baseline bounds on scheduled trial counts.

    Every pending slot may complete in any of four terminal categories. Extremes
    for a single metric are attainable; extremes across metrics need not coexist.
    Trial ordinals and random seeds are deliberately not paired.
    """
    result = {}
    for metric in COUNT_METRICS:
        left = before[metric] if metric != "no_decision" else before["abstained"] + before["error"]
        right = after[metric] if metric != "no_decision" else after["abstained"] + after["error"]
        lower, upper = right - left - before["pending"], right - left + after["pending"]
        direction = ("increased" if lower > 0 else "decreased" if upper < 0 else
                     "unchanged" if lower == upper == 0 else "unresolved")
        result[metric] = {"lower": lower, "upper": upper, "direction": direction}
    return result


def _count_summary():
    return {metric: dict.fromkeys(COUNT_DIRECTIONS, 0) for metric in COUNT_METRICS}


def compare_trials(dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes,
                   *, count_changes=False):
    if type(count_changes) is not bool:
        raise ValueError("count-change selection must be boolean")
    paths = dict(zip(("dataset", "baseline_plan", "baseline_outcomes", "candidate_plan", "candidate_outcomes"),
                     map(Path, (dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes)),
                     strict=True))
    raw = _capture(paths)
    with tempfile.TemporaryDirectory(prefix="lure-trial-comparison-") as temporary:
        staged = {name: Path(temporary) / name for name in paths}
        for name, payload in raw.items():
            _write_new(staged[name], payload)
        baseline = evaluate_trials(staged["dataset"], staged["baseline_plan"], staged["baseline_outcomes"])
        candidate = evaluate_trials(staged["dataset"], staged["candidate_plan"], staged["candidate_outcomes"])
        records, digest = _load_dataset(staged["dataset"])
    if baseline["task"] != candidate["task"] or baseline["threshold"] != candidate["threshold"]:
        raise ValueError("trial comparison requires the same task and declared threshold")
    if baseline["study"] != candidate["study"]:
        raise ValueError("trial comparison requires the same complete case/trial grid")
    truths, before = _counts(records, _decode(raw["baseline_outcomes"])["outcomes"],
                             baseline["task"], baseline["threshold"])
    _, after = _counts(records, _decode(raw["candidate_outcomes"])["outcomes"],
                       candidate["task"], candidate["threshold"])
    transitions = {key: {state: dict.fromkeys(STATES, 0) for state in STATES} for key in FEATURES}
    totals = dict.fromkeys(CHANGES, 0)
    by_class = {name: {"cases": 0, **dict.fromkeys(CHANGES, 0)} for name in ("negative", "positive")}
    cases = []
    count_summary = _count_summary()
    count_by_class = {name: {"cases": 0, "directions": _count_summary()} for name in ("negative", "positive")}
    directions = {
        "all_trials_correct_response": ("gained_all_trials_correct", "lost_all_trials_correct"),
        "any_wrong_response": ("new_any_wrong_response", "removed_any_wrong_response"),
        "any_no_decision": ("new_any_no_decision", "removed_any_no_decision"),
        "decision_flip": ("new_decision_flip", "removed_decision_flip"),
    }
    for record in records:
        left, right = _features(before[record.id]), _features(after[record.id])
        changes = []
        for feature in FEATURES:
            transitions[feature][left[feature]][right[feature]] += 1
            if feature in directions:
                appeared, disappeared = directions[feature]
                if (left[feature], right[feature]) == ("absent", "present"):
                    changes.append(appeared)
                elif (left[feature], right[feature]) == ("present", "absent"):
                    changes.append(disappeared)
        if "unresolved" in left.values() or "unresolved" in right.values():
            changes.append("unresolved_pattern_comparison")
        stratum = by_class["positive" if truths[record.id] else "negative"]
        stratum["cases"] += 1
        for change in changes:
            totals[change] += 1
            stratum[change] += 1
        cases.append({"id": record.id, "expected_label": truths[record.id],
                      "baseline": before[record.id], "candidate": after[record.id], "changes": changes})
        if count_changes:
            detail = _count_changes(before[record.id], after[record.id])
            cases[-1]["count_changes"] = detail
            count_stratum = count_by_class["positive" if truths[record.id] else "negative"]
            count_stratum["cases"] += 1
            for metric, delta in detail.items():
                count_summary[metric][delta["direction"]] += 1
                count_stratum["directions"][metric][delta["direction"]] += 1
    state = ("incomplete" if "incomplete" in (baseline["state"], candidate["state"]) else
             "completed_with_errors" if "completed_with_errors" in (baseline["state"], candidate["state"])
             else "completed")
    result = {
        "schema": SCHEMA, "state": state, "task": baseline["task"], "threshold": baseline["threshold"],
        "pairing": "same_cases_not_trialwise_randomization", "study": baseline["study"],
        "sources": {name + "_sha256": _sha(payload) for name, payload in raw.items()},
        "baseline": {key: baseline[key] for key in ("detector", "state", "attempts")},
        "candidate": {key: candidate[key] for key in ("detector", "state", "attempts")},
        "case_changes": totals, "by_expected_class": by_class,
        "pattern_transitions": transitions, "cases": cases, "limitations": list(LIMITATIONS),
    }
    if count_changes:
        result.update(schema=COUNT_SCHEMA, count_change_summary=count_summary,
                      count_changes_by_expected_class=count_by_class)
        result["limitations"].extend(COUNT_LIMITATIONS)
    if digest != _sha(raw["dataset"]) or _capture(paths) != raw:
        raise ValueError("trial comparison inputs changed during reconstruction")
    return result


def write_trial_comparison(dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, output,
                           *, count_changes=False):
    result = compare_trials(dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes,
                            count_changes=count_changes)
    raw = _json_bytes(result)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("trial comparison report exceeds byte limit")
    _write_new(Path(output), raw)
    return result


def verify_trial_comparison(dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, report):
    supplied = read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial comparison report")
    schema = _decode(supplied).get("schema")
    if schema not in (SCHEMA, COUNT_SCHEMA):
        raise ValueError("unsupported trial comparison report schema")
    options = {"count_changes": True} if schema == COUNT_SCHEMA else {}
    result = compare_trials(dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, **options)
    if read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial comparison report") != supplied:
        raise ValueError("trial comparison report changed during verification")
    return {"schema": "lurebench-trial-comparison-verification-v1",
            "matches_replay": supplied == _json_bytes(result), "replayed_state": result["state"],
            "report_sha256": _sha(supplied), "sources": result["sources"],
            "limitations": list(LIMITATIONS)}
