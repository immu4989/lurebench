"""Declared, exhaustive operational partitions of a finite repeated-trial grid.

Metadata is supplied, never inferred. Empty and unclassified groups remain
visible. No inferential fairness, privacy, deployment or preregistration claim.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _bounded_name, _json_bytes, _sha, _write_new
from .trials import (
    MAX_OUTCOMES_BYTES,
    MAX_PLAN_BYTES,
    _decode,
    _fields,
    _load_dataset,
    _plan,
    _statistics,
    evaluate_trials,
)

PLAN_SCHEMA = "lurebench-trial-slice-plan-v1"
REPORT_SCHEMA = "lurebench-trial-slice-report-v1"
MAX_VALUES = 32
MAX_REPORT_BYTES = 16 * 1024 * 1024
FIELDS = {"language", "channel", "typology", "source", "generator"}
LIMITATIONS = [
    "descriptive_finite_grid_not_population_inference_fairness_or_significance",
    "supplied_attributes_not_inferred_authenticated_or_proven_representative",
    "declared_values_are_exact_case_sensitive_strings_without_normalization",
    "omitted_raw_fields_are_missing_not_dataclass_defaults",
    "missing_invalid_and_unlisted_attributes_remain_separate_and_exhaustive",
    "empty_declared_groups_are_no_records_not_evidence_of_good_performance",
    "small_groups_hashes_and_declared_values_may_identify_people_keep_private",
    "no_suppression_anonymization_or_permission_to_publish_sensitive_groups",
    "hash_binding_is_not_trusted_preregistration_or_execution_authentication",
    "quiescent_trusted_inputs_not_atomic_capture_or_hostile_filesystem_safety",
    "matching_replay_or_completed_accounting_is_not_a_deployment_pass",
]


def _controls(field, values):
    if not isinstance(field, str) or not (
        field in FIELDS or re.fullmatch(r"meta\.[A-Za-z][A-Za-z0-9_]{0,63}", field)
    ):
        raise ValueError("unsupported operational slice field")
    if (not isinstance(values, list) or not 1 <= len(values) <= MAX_VALUES
            or not all(_bounded_name(value) for value in values)
            or len(set(values)) != len(values)):
        raise ValueError("declare one through 32 distinct bounded slice values")


def _capture(dataset, plan, slices=None, outcomes=None):
    paths = {"dataset": (dataset, MAX_DATASET_BYTES), "trial_plan": (plan, MAX_PLAN_BYTES)}
    if slices is not None:
        paths["slice_plan"] = (slices, MAX_PLAN_BYTES)
    if outcomes is not None:
        paths["outcomes"] = (outcomes, MAX_OUTCOMES_BYTES)
    return {name: read_regular_file(Path(path), maximum=maximum, label="trial slice evidence")
            for name, (path, maximum) in paths.items()}


def _source(raw):
    with tempfile.TemporaryDirectory(prefix="lure-trial-slices-") as temporary:
        staged = {name: Path(temporary) / name for name in raw}
        for name, payload in raw.items():
            _write_new(staged[name], payload)
        records, digest = _load_dataset(staged["dataset"])
        plan = _plan(raw["trial_plan"], records, digest)
        report = (evaluate_trials(staged["dataset"], staged["trial_plan"], staged["outcomes"])
                  if "outcomes" in raw else None)
    return records, plan, report


def _declaration(raw, field, values):
    _controls(field, values)
    return {"schema": PLAN_SCHEMA, "dataset_sha256": _sha(raw["dataset"]),
            "trial_plan_sha256": _sha(raw["trial_plan"]), "field": field, "values": values}


def prepare_trial_slices(dataset, plan, output, *, field, values):
    """Bind explicit expected categories before results; never inspect outcomes."""
    raw = _capture(dataset, plan)
    _source(raw)
    result = _declaration(raw, field, values)
    payload = _json_bytes(result)
    if len(payload) > MAX_PLAN_BYTES:
        raise ValueError("slice plan exceeds its byte limit")
    if _capture(dataset, plan) != raw:
        raise ValueError("slice preparation inputs changed")
    _write_new(Path(output), payload)
    return result


def _membership(raw, field, values):
    """Use explicit input fields, not defaults injected by Lure construction."""
    memberships = {}
    for line in raw.decode("utf-8").split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        record = _decode(stripped.encode("utf-8"))
        value = (record.get("meta", {}).get(field[5:]) if field.startswith("meta.")
                 else record.get(field))
        kind = ("missing" if value is None else "invalid" if not _bounded_name(value)
                else "declared" if value in values else "unlisted")
        memberships[record["id"]] = (kind, value if kind == "declared" else None)
    return memberships


def evaluate_trial_slices(dataset, plan, slices, outcomes):
    raw = _capture(dataset, plan, slices, outcomes)
    records, trial_plan, overall = _source(raw)
    declaration = _fields(_decode(raw["slice_plan"]), {
        "schema", "dataset_sha256", "trial_plan_sha256", "field", "values",
    })
    expected = _declaration(raw, declaration["field"], declaration["values"])
    if _json_bytes(declaration) != _json_bytes(expected):
        raise ValueError("slice declaration does not bind the exact dataset and trial plan")
    field, values = declaration["field"], declaration["values"]
    membership = _membership(raw["dataset"], field, values)
    keys = [("declared", value) for value in values] + [
        ("missing", None), ("invalid", None), ("unlisted", None),
    ]
    members = {key: [] for key in keys}
    rows = {key: [] for key in keys}
    for record in records:
        members[membership[record.id]].append(record)
    for row in _decode(raw["outcomes"])["outcomes"]:
        rows[membership[row["id"]]].append(row)
    groups = []
    for key in keys:
        statistics = _statistics(members[key], trial_plan, rows[key])
        if not members[key]:
            statistics["state"] = "no_records"
        groups.append({"kind": key[0], "value": key[1], **statistics})
    coverage = {kind: sum(group["study"]["records"] for group in groups if group["kind"] == kind)
                for kind in ("declared", "missing", "invalid", "unlisted")}
    coverage["all_records_in_declared_values"] = coverage["declared"] == len(records)
    coverage["empty_declared_values"] = sum(
        group["kind"] == "declared" and group["state"] == "no_records" for group in groups
    )
    result = {
        "schema": REPORT_SCHEMA, "state": overall["state"], "field": field,
        "sources": {**overall["sources"], "slice_plan_sha256": _sha(raw["slice_plan"])},
        "coverage": coverage, "overall": overall, "groups": groups,
        "limitations": list(LIMITATIONS),
    }
    if _capture(dataset, plan, slices, outcomes) != raw:
        raise ValueError("trial slice inputs changed during evaluation")
    if len(_json_bytes(result)) > MAX_REPORT_BYTES:
        raise ValueError("trial slice report exceeds its byte limit")
    return result


def write_trial_slices(dataset, plan, slices, outcomes, output):
    report = evaluate_trial_slices(dataset, plan, slices, outcomes)
    _write_new(Path(output), _json_bytes(report))
    return report


def verify_trial_slices(dataset, plan, slices, outcomes, report):
    raw = read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial slice report")
    expected = evaluate_trial_slices(dataset, plan, slices, outcomes)
    if read_regular_file(Path(report), maximum=MAX_REPORT_BYTES, label="trial slice report") != raw:
        raise ValueError("trial slice report changed during verification")
    return {"schema": "lurebench-trial-slice-verification-v1",
            "matches_replay": raw == _json_bytes(expected), "replayed_state": expected["state"],
            "sources": expected["sources"], "supplied_report_sha256": _sha(raw),
            "limitations": ["same_implementation_reproduction_not_independent_authentication",
                            "matching_replay_is_not_a_performance_or_coverage_pass"]}
