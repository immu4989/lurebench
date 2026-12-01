"""Offline, case-preserving change review of two development regression runs.

No significance tests, model calls, deployment approvals or population estimates.
Both sides are reconstructed from one exact dataset and retained predictions.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import _json_bytes, _sha, _write_new
from .regressions import LIMITATIONS, MAX_ARTIFACT_BYTES, ROLE, evaluate_regressions

SCHEMA = "lurebench-regression-comparison-v1"
STATUSES = ("passed", "mismatch", "abstained")
CHANGES = ("retained", "regressed", "recovered", "unresolved")
COMPARISON_LIMITATIONS = [
    *LIMITATIONS,
    "same_cases_and_threshold_not_causal_attribution_or_preregistration",
    "no_new_failures_does_not_mean_all_expectations_met_or_safe_to_deploy",
    "identical_inputs_or_contexts_are_not_new_independent_trials",
    "case_ids_contexts_and_hashes_may_be_identifying",
    "private_temporary_snapshots_not_encryption_or_atomic_filesystem_capture",
]


def _capture(paths):
    return {name: read_regular_file(path, maximum=MAX_ARTIFACT_BYTES,
                                    label="regression comparison input")
            for name, path in paths.items()}


def _change(baseline, candidate):
    if baseline == "passed":
        return "retained" if candidate == "passed" else "regressed"
    return "recovered" if candidate == "passed" else "unresolved"


def compare_regressions(dataset, baseline_plan, baseline_predictions, candidate_plan, candidate_predictions):
    """Reconstruct both runs from private snapshots; never trust report summaries.

    Original inputs must remain quiescent. The final reread detects ordinary
    changes, not an adversarial writer or a change after this function returns.
    """
    paths = dict(zip(
        ("dataset", "baseline_plan", "baseline_predictions", "candidate_plan", "candidate_predictions"),
        map(Path, (dataset, baseline_plan, baseline_predictions, candidate_plan, candidate_predictions)),
        strict=True,
    ))
    raw = _capture(paths)
    with tempfile.TemporaryDirectory(prefix="lure-regression-comparison-") as temporary:
        staged = {name: Path(temporary) / name for name in paths}
        for name, payload in raw.items():
            _write_new(staged[name], payload)
        baseline = evaluate_regressions(staged["dataset"], staged["baseline_plan"], staged["baseline_predictions"])
        candidate = evaluate_regressions(staged["dataset"], staged["candidate_plan"], staged["candidate_predictions"])
    if baseline["threshold"] != candidate["threshold"]:
        raise ValueError("regression comparison requires the same declared threshold")
    counts = dict.fromkeys(CHANGES, 0)
    matrix = {before: dict.fromkeys(STATUSES, 0) for before in STATUSES}
    strata = {name: {"cases": 0, **dict.fromkeys(CHANGES, 0)} for name in ("benign", "fraud")}
    cases = []
    for before, after in zip(baseline["cases"], candidate["cases"], strict=True):
        if (before["id"], before["expected_label"]) != (after["id"], after["expected_label"]):
            raise ValueError("regression comparison case identities differ")
        change = _change(before["status"], after["status"])
        counts[change] += 1
        matrix[before["status"]][after["status"]] += 1
        stratum = strata["fraud" if before["expected_label"] else "benign"]
        stratum["cases"] += 1
        stratum[change] += 1
        cases.append({
            "id": before["id"], "expected_label": before["expected_label"], "change": change,
            "baseline": {key: before[key] for key in ("observed_label", "status")},
            "candidate": {key: after[key] for key in ("observed_label", "status")},
        })
    result = {
        "schema": SCHEMA, "purpose": ROLE, "threshold": baseline["threshold"],
        "no_new_failures": counts["regressed"] == 0,
        "candidate_expectations_met": candidate["expectations_met"],
        "counts": {"cases": len(cases),
                   "declared_lineage_components": baseline["counts"]["declared_lineage_components"], **counts},
        "transition_matrix": matrix, "by_expected_class": strata, "cases": cases,
        "sources": {name + "_sha256": _sha(payload) for name, payload in raw.items()},
        "baseline": {key: baseline[key] for key in ("detector", "expectations_met", "counts")},
        "candidate": {key: candidate[key] for key in ("detector", "expectations_met", "counts")},
        "limitations": list(COMPARISON_LIMITATIONS),
    }
    if _capture(paths) != raw:
        raise ValueError("regression comparison inputs changed during reconstruction")
    return result


def write_regression_comparison(dataset, baseline_plan, baseline_predictions, candidate_plan,
                                candidate_predictions, output):
    result = compare_regressions(dataset, baseline_plan, baseline_predictions, candidate_plan, candidate_predictions)
    raw = _json_bytes(result)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("regression comparison exceeds byte limit")
    _write_new(Path(output), raw)
    return result


def verify_regression_comparison(dataset, baseline_plan, baseline_predictions, candidate_plan,
                                 candidate_predictions, report):
    """Read-only exact report reproduction, including all failures and limitations."""
    supplied = read_regular_file(Path(report), maximum=MAX_ARTIFACT_BYTES, label="regression comparison")
    result = compare_regressions(dataset, baseline_plan, baseline_predictions, candidate_plan, candidate_predictions)
    if read_regular_file(Path(report), maximum=MAX_ARTIFACT_BYTES, label="regression comparison") != supplied:
        raise ValueError("regression comparison report changed during verification")
    return {
        "schema": "lurebench-regression-comparison-verification-v1",
        "matches_replay": supplied == _json_bytes(result),
        "report_sha256": _sha(supplied),
        "no_new_failures": result["no_new_failures"],
        "candidate_expectations_met": result["candidate_expectations_met"],
        "sources": result["sources"], "limitations": list(COMPARISON_LIMITATIONS),
    }
