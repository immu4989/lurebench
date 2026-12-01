"""Strict offline bridge for an explicitly declared Inspect probability profile.

This is NOT a general Inspect log reader. No SDK, task import, attachment fetch,
model construction, score recomputation, epoch reduction or numeric coercion.
"""
from __future__ import annotations

from pathlib import Path

from .local_io import read_regular_file
from .predictions import (
    MAX_PREDICTION_BYTES,
    SCHEMA,
    _admit_bytes,
    _bounded_name,
    _dataset,
    _json_bytes,
    _sha,
    _write_new,
)
from .probability import validate_score
from .receipts import canonical_json, loads_strict_json

PROFILE = "lurebench-inspect-probability-v1"
INSPECT_VERSION = "0.3.291"
MAX_LOG_BYTES = 64 * 1024 * 1024
LIMITATIONS = [
    "narrow_declared_probability_profile_not_general_inspect_log_support",
    "scores_model_version_and_run_identity_are_self_reported_not_authenticated",
    "single_complete_epoch_only_no_errors_retries_score_edits_or_abstention_mapping",
    "source_log_may_contain_sensitive_transcripts_keep_it_private",
    "same_implementation_replay_not_independent_methodology_or_accuracy_validation",
]


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Inspect profile requires an object")
    return value


def _count(value: object, expected: int) -> None:
    if type(value) is not int or value != expected:
        raise ValueError("Inspect profile count or epoch is inconsistent")


def _empty(value: object) -> None:
    if value is not None and not (isinstance(value, list) and not value):
        raise ValueError("Inspect profile does not admit edits, retries or reductions")


def _probability(score: object) -> float:
    score = _object(score)
    _empty(score.get("history"))
    if score.get("reason") is not None:
        raise ValueError("abnormal Inspect scores are not probabilities")
    if score.get("metadata") is not None:
        if _object(score["metadata"]).get("unscored_reason") is not None:
            raise ValueError("unscored Inspect samples are not probabilities")
    probability = validate_score(score.get("value"))
    if probability is None:
        raise ValueError("missing Inspect probabilities are not abstentions")
    return probability


def _identity_reductions(value: object, scorer: str, rows: dict) -> None:
    # Inspect writes an identity copy even for one epoch. Verify it, never average it.
    if value is None or value == []:
        return
    if not isinstance(value, list) or len(value) != 1:
        raise ValueError("only a single-scorer identity reduction is supported")
    reduction = _object(value[0])
    if reduction.get("scorer") != scorer or reduction.get("reducer") is not None:
        raise ValueError("reduced Inspect scores are not individual predictions")
    samples = reduction.get("samples")
    if not isinstance(samples, list) or len(samples) != len(rows):
        raise ValueError("Inspect identity reduction has incomplete coverage")
    seen = set()
    for sample in samples:
        sample = _object(sample)
        identifier = sample.get("sample_id")
        if not isinstance(identifier, str) or identifier not in rows or identifier in seen:
            raise ValueError("Inspect identity reduction has invalid sample IDs")
        seen.add(identifier)
        if _probability(sample) != rows[identifier]["score"]:
            raise ValueError("Inspect identity reduction differs from the sample score")


def _converted_bytes(dataset: Path, log: Path) -> tuple[bytes, dict]:
    raw = read_regular_file(log, maximum=MAX_LOG_BYTES, label="Inspect log")
    try:
        value = _object(loads_strict_json(raw))
    except ValueError:
        raise ValueError("Inspect log must be strict bounded UTF-8 JSON") from None
    _count(value.get("version"), 2)
    if (value.get("status") != "success" or value.get("error") is not None
            or value.get("invalidated", False) is not False):
        raise ValueError("Inspect profile requires a successful, non-invalidated run")
    for key in ("log_updates", "config_updates"):
        _empty(value.get(key))
    spec = _object(value.get("eval"))
    if _object(spec.get("packages")).get("inspect_ai") != INSPECT_VERSION:
        raise ValueError("Inspect producer version has not been reference-tested")
    if not all(_bounded_name(spec.get(key)) for key in ("model", "eval_id", "run_id")):
        raise ValueError("Inspect model and run identities must be declared")
    if spec.get("shards") is not None:
        raise ValueError("merged Inspect shards require separate review")
    config = _object(spec.get("config"))
    _count(config.get("epochs"), 1)
    if config.get("retry_on_error") is not None:
        _count(config["retry_on_error"], 0)
    if (config.get("limit") is not None or config.get("sample_id") is not None
            or config.get("log_samples", True) is not True):
        raise ValueError("Inspect profile does not admit filtered or unlogged cohorts")
    contract = _object(_object(spec.get("metadata")).get("lurebench"))
    if set(contract) != {"schema", "task", "scorer", "score_semantics", "dataset_sha256"}:
        raise ValueError("Inspect probability declaration has unsupported fields")
    if (contract["schema"] != PROFILE or contract["task"] not in ("fraud", "provenance")
            or contract["score_semantics"] != "positive_class_probability"
            or not _bounded_name(contract["scorer"])):
        raise ValueError("explicit positive-class probability semantics are required")
    if canonical_json(_object(value.get("metadata")).get("lurebench")) != canonical_json(contract):
        raise ValueError("Inspect current and original probability declarations differ")
    records, digest = _dataset(dataset)
    if contract["dataset_sha256"] != digest:
        raise ValueError("Inspect declaration does not bind these dataset bytes")
    n = len(records)
    dataset_spec = _object(spec.get("dataset"))
    _count(dataset_spec.get("samples"), n)
    if dataset_spec.get("sample_ids") is not None:
        identifiers = dataset_spec["sample_ids"]
        if (not isinstance(identifiers, list) or len(identifiers) != n
                or not all(isinstance(identifier, str) for identifier in identifiers)
                or set(identifiers) != {record.id for record in records}):
            raise ValueError("Inspect dataset ID declaration differs from the cohort")
    _count(value.get("total_samples"), n)
    results = _object(value.get("results"))
    if "sample_reductions" in results:
        raise ValueError("legacy Inspect reduction aliases are unsupported")
    for key in ("total_samples", "completed_samples"):
        _count(results.get(key), n)
    if results.get("logged_samples") is not None:
        _count(results["logged_samples"], n)
    if results.get("early_stopping") is not None:
        raise ValueError("early-stopped Inspect runs require separate review")
    summaries = results.get("scores")
    if not isinstance(summaries, list):
        raise ValueError("Inspect scorer summary is missing")
    selected = [s for s in summaries if _object(s).get("name") == contract["scorer"]]
    if len(selected) != 1:
        raise ValueError("Inspect scorer summary must be unambiguous")
    _count(selected[0].get("scored_samples"), n)
    _count(selected[0].get("unscored_samples"), 0)
    if selected[0].get("reducer") is not None:
        raise ValueError("reduced Inspect scores are not individual predictions")
    samples = value.get("samples")
    if not isinstance(samples, list) or len(samples) != n:
        raise ValueError("Inspect profile requires every sample exactly once")
    expected, seen, rows = {r.id: r for r in records}, set(), []
    for sample in samples:
        sample = _object(sample)
        identifier = sample.get("id")
        if not isinstance(identifier, str) or identifier not in expected or identifier in seen:
            raise ValueError("Inspect sample IDs must match the dataset without coercion")
        seen.add(identifier)
        _count(sample.get("epoch"), 1)
        if sample.get("input") != expected[identifier].text:
            raise ValueError("Inspect sample input must be the exact plain-text message")
        for key in ("error", "invalidation", "limit"):
            if sample.get(key) is not None:
                raise ValueError("Inspect sample failed, was invalidated or hit a limit")
        _empty(sample.get("error_retries"))
        _empty(sample.get("model_fallbacks"))
        if "score" in sample or "transcript" in sample:
            raise ValueError("legacy Inspect sample aliases are unsupported")
        probability = _probability(_object(sample.get("scores")).get(contract["scorer"]))
        rows.append({"id": identifier, "text_sha256": _sha(expected[identifier].text.encode("utf-8")),
                     "status": "scored", "score": probability})
    # Stable dataset order, not source position; source byte identity remains explicit.
    by_id = {row["id"]: row for row in rows}
    _identity_reductions(value.get("reductions"), contract["scorer"], by_id)
    prediction = {
        "schema": SCHEMA, "task": contract["task"],
        "score_semantics": "positive_class_probability", "dataset_sha256": digest,
        "detector": {
            "name": spec["model"],
            "context": f"inspect-json-v2:{_sha(raw)}:profile:{_sha(canonical_json(contract))}",
        },
        "records": [by_id[r.id] for r in records],
    }
    output = _json_bytes(prediction)
    _admit_bytes(dataset, output)  # Shared complete coverage/text-keyed consistency checks.
    return output, {
        "schema": "lurebench-inspect-conversion-v1", "profile": PROFILE,
        "inspect_version": INSPECT_VERSION, "records": n,
        "sources": {"dataset_sha256": digest, "inspect_log_sha256": _sha(raw)},
        "predictions_sha256": _sha(output), "limitations": list(LIMITATIONS),
    }


def convert_inspect_predictions(dataset: Path, log: Path, output: Path) -> dict:
    raw, report = _converted_bytes(dataset, log)
    _write_new(output, raw)
    return report


def verify_inspect_predictions(dataset: Path, log: Path, predictions: Path) -> dict:
    raw, report = _converted_bytes(dataset, log)
    supplied = read_regular_file(predictions, maximum=MAX_PREDICTION_BYTES, label="predictions")
    return {**report, "matches_replay": supplied == raw}
