"""Private, source-reconstructed conditional reference-rate sensitivity.

Keep the complete existing count report nested as evidence, without altering
its format. Rates are finite sensitivity envelopes, not confidence intervals.
"""
from __future__ import annotations

from pathlib import Path

from .label_rates_math import compute_label_rates
from .label_sensitivity import _capture, compare_label_sensitivity
from .local_io import read_regular_file
from .predictions import _json_bytes, _sha, _write_new

SCHEMA = "lurebench-label-rates-v1"
MAX_REPORT_BYTES = 16 * 1024 * 1024
LIMITATIONS = [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized",
]


def compare_label_rates(dataset, baseline_plan, baseline_outcomes,
                        candidate_plan, candidate_outcomes, evidence):
    sources = (dataset, baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, evidence)
    reference = compare_label_sensitivity(*sources)
    cases = [{name: case[name] for name in
              ("id", "original_label", "allowed_labels", "baseline", "candidate")}
             for case in reference["analysis"]["cases"]]
    report = {"schema": SCHEMA, "reference_report": reference,
              "analysis": compute_label_rates(cases), "limitations": list(LIMITATIONS)}
    final_bindings = {name + "_sha256": _sha(raw) for name, raw in _capture(sources).items()}
    if final_bindings != reference["sources"]:
        raise ValueError("conditional rate sources changed during reconstruction")
    if len(_json_bytes(report)) > MAX_REPORT_BYTES:
        raise ValueError("conditional rate report exceeds its byte limit")
    return report


def write_label_rates(dataset, baseline_plan, baseline_outcomes,
                      candidate_plan, candidate_outcomes, evidence, output):
    result = compare_label_rates(dataset, baseline_plan, baseline_outcomes,
                                 candidate_plan, candidate_outcomes, evidence)
    _write_new(Path(output), _json_bytes(result))
    return result


def verify_label_rates(dataset, baseline_plan, baseline_outcomes,
                       candidate_plan, candidate_outcomes, evidence, report):
    path = Path(report)
    raw = read_regular_file(path, maximum=MAX_REPORT_BYTES, allow_empty=True,
                            label="conditional rate report")
    expected = compare_label_rates(dataset, baseline_plan, baseline_outcomes,
                                   candidate_plan, candidate_outcomes, evidence)
    if read_regular_file(path, maximum=MAX_REPORT_BYTES, allow_empty=True,
                          label="conditional rate report") != raw:
        raise ValueError("conditional rate report changed during verification")
    return {"schema": "lurebench-label-rates-verification-v1",
            "matches_replay": raw == _json_bytes(expected),
            "sources": expected["reference_report"]["sources"],
            "supplied_report_sha256": _sha(raw), "limitations": list(LIMITATIONS)}
