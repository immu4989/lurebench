"""Development-only regression expectations for complete external fraud predictions.

Synthetic declarations and license/label metadata are not independently verified.
No model execution, parameter selection, provider calls, or held-out accuracy claims.
"""
from __future__ import annotations

import re
from pathlib import Path

from .lineage import lineage_components
from .local_io import read_regular_file
from .predictions import _admit_bytes, _bounded_name, _json_bytes, _sha, _write_new
from .probability import validate_threshold
from .receipts import loads_strict_json
from .schema import load_jsonl_with_digest

ROLE = "development_regression"
PLAN_SCHEMA = "lurebench-regression-plan-v1"
REPORT_SCHEMA = "lurebench-regression-report-v1"
MAX_CASES = 1000
MAX_DATASET_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
LIMITATIONS = [
    "development_regressions_not_heldout_or_population_performance",
    "synthetic_labels_licenses_and_review_declarations_are_not_authenticated",
    "no_automatic_defanging_privacy_screening_or_permission_to_publish",
    "external_predictions_and_detector_context_are_self_reported",
    "abstentions_fail_expectations_not_negative_predictions",
    "incomplete_or_error_predictions_reject_the_run_not_silently_dropped",
    "same_implementation_replay_not_independent_authentication_or_execution_proof",
]


def _records(dataset):
    records, digest = load_jsonl_with_digest(
        dataset, max_bytes=MAX_DATASET_BYTES, max_record_bytes=64 * 1024,
    )
    if not 1 <= len(records) <= MAX_CASES or len({r.id for r in records}) != len(records):
        raise ValueError("regressions require 1 through 1000 uniquely identified cases")
    for record in records:
        meta = record.meta
        if (
            not re.fullmatch(r"[a-z][a-z0-9._-]{0,63}", record.id)
            or not record.text.strip()
            or meta.get("evaluation_role") != ROLE
            or meta.get("synthetic") is not True
            or not _bounded_name(meta.get("license"))
            or not _bounded_name(meta.get("family_id"))
            or meta.get("label_review") not in ("synthetic_fixture", "human_reviewed")
            or (record.source == "ai" and not _bounded_name(record.generator))
            or (record.source == "human" and record.generator is not None)
        ):
            raise ValueError("case lacks bounded identity or explicit regression provenance")
    families = lineage_components(records)
    return records, digest, len(set(families.values()))


def _value(records, digest, *, name, context, threshold):
    if not all(_bounded_name(item) for item in (name, context)):
        raise ValueError("declare bounded detector name and reviewed context")
    return {
        "schema": PLAN_SCHEMA, "purpose": ROLE, "task": "fraud",
        "dataset_sha256": digest, "detector": {"name": name, "context": context},
        "threshold": validate_threshold(threshold),
        "cases": [
            {"id": record.id, "text_sha256": _sha(record.text.encode("utf-8")),
             "expected_label": record.label}
            for record in sorted(records, key=lambda item: item.id)
        ],
    }


def load_regression_cases(dataset: Path):
    """Load the bounded development-only case profile and exact source commitment."""
    return _records(dataset)


def regression_plan(dataset: Path, *, name, context, threshold):
    """Construct a validated plan in memory without publishing files."""
    records, digest, _ = load_regression_cases(dataset)
    return _value(records, digest, name=name, context=context, threshold=threshold)


def prepare_regressions(dataset: Path, output: Path, *, name, context, threshold):
    plan = regression_plan(dataset, name=name, context=context, threshold=threshold)
    raw = _json_bytes(plan)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("regression plan exceeds byte limit")
    _write_new(Path(output), raw)
    return {"schema": PLAN_SCHEMA, "cases": len(plan["cases"]), "plan_sha256": _sha(raw),
            "purpose": ROLE}


def evaluate_regressions(dataset: Path, plan: Path, predictions: Path):
    records, digest, families = _records(dataset)
    plan_raw = read_regular_file(plan, maximum=MAX_ARTIFACT_BYTES, label="regression plan")
    value = loads_strict_json(plan_raw)
    if not isinstance(value, dict) or set(value) != {
        "schema", "purpose", "task", "dataset_sha256", "detector", "threshold", "cases",
    }:
        raise ValueError("unsupported regression plan")
    detector = value["detector"]
    if not isinstance(detector, dict) or set(detector) != {"name", "context"}:
        raise ValueError("invalid regression detector")
    expected = _value(records, digest, name=detector["name"], context=detector["context"],
                      threshold=value["threshold"])
    # Canonical bytes preserve bool/int distinctions while permitting JSON whitespace.
    if _json_bytes(value) != _json_bytes(expected):
        raise ValueError("regression plan does not reconstruct from its exact dataset")
    prediction_raw = read_regular_file(
        predictions, maximum=MAX_ARTIFACT_BYTES, label="regression predictions",
    )
    _, receipt = _admit_bytes(Path(dataset), prediction_raw)
    if receipt["sources"]["dataset_sha256"] != digest:
        raise ValueError("regression dataset changed during prediction admission")
    supplied = loads_strict_json(prediction_raw)
    if supplied["task"] != "fraud" or supplied["detector"] != detector:
        raise ValueError("predictions differ from the declared regression task or detector")
    by_id = {row["id"]: row for row in supplied["records"]}
    outcomes = []
    for record in sorted(records, key=lambda item: item.id):
        row = by_id[record.id]
        observed = None if row["score"] is None else int(row["score"] >= value["threshold"])
        status = "abstained" if observed is None else (
            "passed" if observed == record.label else "mismatch"
        )
        outcomes.append({"id": record.id, "expected_label": record.label,
                         "observed_label": observed, "status": status})
    counts = {
        "cases": len(outcomes), "declared_lineage_components": families,
        "passed": sum(row["status"] == "passed" for row in outcomes),
        "mismatched": sum(row["status"] == "mismatch" for row in outcomes),
        "abstained": sum(row["status"] == "abstained" for row in outcomes),
    }
    counts["failed"] = counts["mismatched"] + counts["abstained"]
    return {
        "schema": REPORT_SCHEMA, "purpose": ROLE,
        "expectations_met": counts["failed"] == 0, "counts": counts,
        "sources": {"dataset_sha256": digest, "plan_sha256": _sha(plan_raw),
                    "predictions_sha256": _sha(prediction_raw)},
        "detector": detector, "threshold": value["threshold"], "cases": outcomes,
        "limitations": list(LIMITATIONS),
    }


def write_regression_report(dataset: Path, plan: Path, predictions: Path, output: Path):
    result = evaluate_regressions(dataset, plan, predictions)
    raw = _json_bytes(result)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("regression report exceeds byte limit")
    _write_new(Path(output), raw)
    return result


def verify_regressions(dataset: Path, plan: Path, predictions: Path, report: Path):
    result = evaluate_regressions(dataset, plan, predictions)
    supplied = read_regular_file(report, maximum=MAX_ARTIFACT_BYTES, label="regression report")
    return {
        "schema": "lurebench-regression-verification-v1",
        "matches_replay": supplied == _json_bytes(result),
        "expectations_met": result["expectations_met"],
        "sources": result["sources"], "limitations": list(LIMITATIONS),
    }
