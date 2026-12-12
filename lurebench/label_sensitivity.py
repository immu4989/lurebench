"""Offline, source-bound sensitivity to explicitly disputed fraud reference labels.

No adjudication, corpus relabeling, new inference or population guarantee.
Inputs and reports contain private identifiers and should remain private.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .trial_comparison import compare_trials
from .trials import MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES, _decode, _load_dataset

SCHEMA = "lurebench-label-sensitivity-v1"
MAX_REPORT_BYTES = 16 * 1024 * 1024
SOURCE_NAMES = ("dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
                "candidate_outcomes", "evidence")
LIMITATIONS = [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
]


def _capture(paths):
    from .label_evidence import MAX_EVIDENCE_BYTES

    limits = (MAX_DATASET_BYTES, MAX_PLAN_BYTES, MAX_OUTCOMES_BYTES,
              MAX_PLAN_BYTES, MAX_OUTCOMES_BYTES, MAX_EVIDENCE_BYTES)
    return {name: read_regular_file(Path(path), maximum=limit, label="label sensitivity source")
            for name, path, limit in zip(SOURCE_NAMES, paths, limits, strict=True)}


def _counts(records, outcomes, threshold):
    counts = {record.id: dict.fromkeys(("positive", "negative", "abstained", "error", "pending"), 0)
              for record in records}
    # The existing comparison has already admitted every status/score and the
    # complete case/trial grid. Count predicted polarity, not the stored grade.
    for row in _decode(outcomes)["outcomes"]:
        category = (("positive" if row["score"] >= threshold else "negative")
                    if row["status"] == "scored" else row["status"])
        counts[row["id"]][category] += 1
    return counts


def compare_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
                              candidate_plan, candidate_outcomes, evidence):
    from .label_evidence import load_label_evidence
    from .label_sensitivity_math import compute_label_sensitivity

    paths = (dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, evidence)
    raw = _capture(paths)
    with tempfile.TemporaryDirectory(prefix="lure-label-sensitivity-") as temporary:
        staged = {name: Path(temporary) / name for name in SOURCE_NAMES}
        for name, payload in raw.items():
            _write_new(staged[name], payload)
        comparison = compare_trials(*(staged[name] for name in SOURCE_NAMES[:-1]))
        if comparison["task"] != "fraud":
            raise ValueError("label sensitivity requires the fraud task")
        records, _ = _load_dataset(staged["dataset"])
        admitted = load_label_evidence(staged["dataset"], staged["evidence"])
        before = _counts(records, raw["baseline_outcomes"], comparison["threshold"])
        after = _counts(records, raw["candidate_outcomes"], comparison["threshold"])
        analysis = compute_label_sensitivity([
            {"id": record.id, "original_label": record.label,
             "allowed_labels": admitted["allowed_labels"][record.id],
             "baseline": before[record.id], "candidate": after[record.id]}
            for record in records
        ])
    result = {"schema": SCHEMA, "task": "fraud", "reference_policy": "two-reviewer-agreement-v1",
              "sources": {name + "_sha256": _sha(value) for name, value in raw.items()},
              "review_coverage": admitted["review_coverage"], "analysis": analysis,
              "limitations": list(LIMITATIONS)}
    if _capture(paths) != raw:
        raise ValueError("label sensitivity sources changed during reconstruction")
    if len(_json_bytes(result)) > MAX_REPORT_BYTES:
        raise ValueError("label sensitivity report exceeds its byte limit")
    return result


def write_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
                            candidate_plan, candidate_outcomes, evidence, output):
    result = compare_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
                                       candidate_plan, candidate_outcomes, evidence)
    _write_new(Path(output), _json_bytes(result))
    return result


def verify_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
                             candidate_plan, candidate_outcomes, evidence, report):
    report = Path(report)
    raw = read_regular_file(report, maximum=MAX_REPORT_BYTES, allow_empty=True,
                            label="label sensitivity report")
    expected = compare_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
                                         candidate_plan, candidate_outcomes, evidence)
    if read_regular_file(report, maximum=MAX_REPORT_BYTES, allow_empty=True,
                          label="label sensitivity report") != raw:
        raise ValueError("label sensitivity report changed during verification")
    return {"schema": "lurebench-label-sensitivity-verification-v1",
            "matches_replay": raw == _json_bytes(expected), "sources": expected["sources"],
            "supplied_report_sha256": _sha(raw), "limitations": list(LIMITATIONS)}
