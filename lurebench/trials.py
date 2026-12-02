"""Offline, explicitly scheduled repeated-trial accounting.

Distinct (record, trial) outcomes are never collapsed into a text-keyed cache.
Reports describe this finite grid, not future-trial probabilities or population
confidence intervals. No provider execution, automatic retries or score imputation.
"""
from __future__ import annotations

from pathlib import Path

from .local_io import read_regular_file
from .predictions import _bounded_name, _dataset, _json_bytes, _sha, _write_new
from .probability import validate_score, validate_threshold
from .receipts import loads_strict_json

PLAN_SCHEMA = "lurebench-trial-plan-v1"
OUTCOMES_SCHEMA = "lurebench-trial-outcomes-v1"
REPORT_SCHEMA = "lurebench-trial-report-v1"
MAX_TRIALS = 100
MAX_OBSERVATIONS = 50_000
MAX_PLAN_BYTES = 64 * 1024
MAX_OUTCOMES_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 1024 * 1024
STATUSES = ("scored", "abstained", "error", "pending")
ERROR_CODES = ("timeout", "invalid_output", "unavailable", "other")
LIMITATIONS = [
    "finite_declared_case_trial_grid_not_future_reliability_or_population_inference",
    "pending_bounds_are_completion_possibilities_not_confidence_intervals",
    "abstentions_and_errors_are_no_decisions_not_correct_or_wrong_binary_predictions",
    "same_text_can_have_different_trial_outcomes_no_text_cache_or_implicit_averaging",
    "outcomes_attempts_configurations_and_trial_independence_are_self_reported",
    "hashes_do_not_prove_preregistration_authentication_or_anonymization",
    "no_blinding_label_quality_sampling_or_operational_safety_validation",
    "a_complete_accounting_or_matching_replay_is_not_a_deployment_pass",
]


def _fields(value: object, fields: set[str]) -> dict:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("trial evidence fields do not match the supported contract")
    return value


def _decode(raw: bytes) -> dict:
    try:
        value = loads_strict_json(raw)
    except ValueError:
        raise ValueError("trial evidence must be strict bounded UTF-8 JSON") from None
    if not isinstance(value, dict):
        raise ValueError("trial evidence must be an object")
    return value


def _load_dataset(path: Path):
    try:
        return _dataset(path)
    except (ValueError, TypeError):
        raise ValueError("trial dataset must have valid unique IDs and nonblank texts") from None


def _plan(raw: bytes, records: list, digest: str) -> dict:
    value = _fields(_decode(raw), {
        "schema", "task", "dataset_sha256", "records", "trials", "detector", "threshold",
    })
    if value["schema"] != PLAN_SCHEMA or value["task"] not in ("fraud", "provenance"):
        raise ValueError("unsupported trial plan or task")
    if value["dataset_sha256"] != digest:
        raise ValueError("trial plan does not bind these exact dataset bytes")
    if type(value["records"]) is not int or value["records"] != len(records):
        raise ValueError("trial plan has an inconsistent record count")
    trials = value["trials"]
    if (type(trials) is not int or not 2 <= trials <= MAX_TRIALS
            or len(records) * trials > MAX_OBSERVATIONS):
        raise ValueError("trial grid exceeds its declared record/trial work bounds")
    detector = _fields(value["detector"], {"name", "context"})
    if not all(_bounded_name(item) for item in detector.values()):
        raise ValueError("trial detector name/context must be bounded strings")
    validate_threshold(value["threshold"])
    return value


def prepare_trials(
    dataset: Path, output: Path, *, task: str, name: str, context: str,
    trials: int, threshold: float,
) -> dict:
    records, digest = _load_dataset(dataset)
    plan = {
        "schema": PLAN_SCHEMA, "task": task, "dataset_sha256": digest,
        "records": len(records), "trials": trials,
        "detector": {"name": name, "context": context},
        "threshold": validate_threshold(threshold),
    }
    # Validate the work budget before constructing the full pending grid.
    raw_plan = _json_bytes(plan)
    if len(raw_plan) > MAX_PLAN_BYTES:
        raise ValueError("trial plan exceeds its byte limit")
    _plan(raw_plan, records, digest)
    text_digests = {record.id: _sha(record.text.encode("utf-8")) for record in records}
    outcomes = {
        "schema": OUTCOMES_SCHEMA, "plan_sha256": _sha(raw_plan),
        "outcomes": [
            {"id": record.id, "text_sha256": text_digests[record.id],
             "trial": trial, "status": "pending", "score": None, "error_code": None}
            for record in records for trial in range(1, trials + 1)
        ],
    }
    raw_outcomes = _json_bytes(outcomes)
    if len(raw_outcomes) > MAX_OUTCOMES_BYTES:
        raise ValueError("trial outcomes exceed their byte limit")
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("trial output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    _write_new(output / "plan.json", raw_plan)
    _write_new(output / "outcomes.json", raw_outcomes)
    return {
        "schema": PLAN_SCHEMA, "plan_sha256": _sha(raw_plan),
        "records": len(records), "trials": trials,
        "scheduled_observations": len(records) * trials, "state": "pending",
    }


def _rate(numerator: int, denominator: int) -> dict:
    return {
        "numerator": numerator, "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def _pending_bounds(lower: int, upper: int, denominator: int) -> dict:
    return {
        "lower_count": lower, "upper_count": upper, "denominator": denominator,
        "lower": lower / denominator if denominator else None,
        "upper": upper / denominator if denominator else None,
    }


def _case_bounds(correct: int, wrong: int, no_decision: int, pending: int) -> dict:
    total = correct + wrong + no_decision + pending
    flip = correct > 0 and wrong > 0
    possible_flip = (
        flip or (correct > 0 and pending > 0)
        or (wrong > 0 and pending > 0) or pending >= 2
    )
    return {
        "all_trials_correct_response": (correct == total, correct + pending == total),
        "all_trials_scored": (correct + wrong == total, correct + wrong + pending == total),
        "any_wrong_response": (wrong > 0, wrong + pending > 0),
        "any_no_decision": (no_decision > 0, no_decision + pending > 0),
        "decision_flip": (flip, possible_flip),
    }


def _bucket() -> dict:
    return {
        "outcomes": dict.fromkeys(STATUSES, 0), "errors": dict.fromkeys(ERROR_CODES, 0),
        "confusion": dict.fromkeys(("tp", "fp", "tn", "fn"), 0),
    }


def _summarize(bucket: dict, planned: int) -> dict:
    correct = bucket["confusion"]["tp"] + bucket["confusion"]["tn"]
    return {
        **bucket, "planned_observations": planned,
        "scored_fraction": _rate(bucket["outcomes"]["scored"], planned),
        "correct_response_fraction": _rate(correct, planned),
        "answered_only_accuracy": _rate(correct, bucket["outcomes"]["scored"]),
    }


def evaluate_trials(dataset: Path, plan_path: Path, outcomes_path: Path) -> dict:
    records, dataset_digest = _load_dataset(dataset)
    plan_raw = read_regular_file(plan_path, maximum=MAX_PLAN_BYTES, label="trial plan")
    plan = _plan(plan_raw, records, dataset_digest)
    raw = read_regular_file(outcomes_path, maximum=MAX_OUTCOMES_BYTES, label="trial outcomes")
    outcomes = _fields(_decode(raw), {"schema", "plan_sha256", "outcomes"})
    if outcomes["schema"] != OUTCOMES_SCHEMA or outcomes["plan_sha256"] != _sha(plan_raw):
        raise ValueError("trial outcomes do not bind this exact plan")
    return {
        "schema": REPORT_SCHEMA, "task": plan["task"],
        "detector": plan["detector"], "threshold": validate_threshold(plan["threshold"]),
        "sources": {"dataset_sha256": dataset_digest, "plan_sha256": _sha(plan_raw),
                    "outcomes_sha256": _sha(raw)},
        **_statistics(records, plan, outcomes["outcomes"]),
        "bounds_semantics": "possible_completions_of_pending_slots_not_statistical_intervals",
        "limitations": list(LIMITATIONS),
    }


def _statistics(records, plan, rows):
    """Account for a complete grid (possibly empty) under an admitted trial plan.

    Internal primitive: callers must validate source bindings and plan controls.
    Every supplied row is still checked, including subset coverage and types.
    """
    trials, count = plan["trials"], len(records)
    if not isinstance(rows, list) or len(rows) != count * trials:
        raise ValueError("every scheduled record/trial slot must be present")
    expected = {record.id: record for record in records}
    text_digests = {record.id: _sha(record.text.encode("utf-8")) for record in records}
    truths = {
        record.id: record.label if plan["task"] == "fraud" else int(record.source == "ai")
        for record in records
    }
    case_counts = {record.id: dict.fromkeys(("correct", "wrong", "no_decision", "pending"), 0)
                   for record in records}
    total = _bucket()
    per_trial = [_bucket() for _ in range(trials)]
    seen = set()
    threshold = validate_threshold(plan["threshold"])
    for row in rows:
        row = _fields(row, {"id", "text_sha256", "trial", "status", "score", "error_code"})
        identifier, trial, status = row["id"], row["trial"], row["status"]
        if (not isinstance(identifier, str) or identifier not in expected
                or type(trial) is not int or not 1 <= trial <= trials
                or (identifier, trial) in seen):
            raise ValueError("trial outcomes contain duplicate or unknown grid coordinates")
        seen.add((identifier, trial))
        if row["text_sha256"] != text_digests[identifier]:
            raise ValueError("trial outcome text binding differs from the dataset")
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError("trial outcome status is unsupported")
        score = validate_score(row["score"])
        if (status == "scored") != (score is not None):
            raise ValueError("only scored trial outcomes may carry a probability")
        error_code = row["error_code"]
        if status == "error":
            if not isinstance(error_code, str) or error_code not in ERROR_CODES:
                raise ValueError("error trials require a supported non-sensitive error code")
        elif error_code is not None:
            raise ValueError("non-error trials must not carry an error code")
        buckets = (total, per_trial[trial - 1])
        for bucket in buckets:
            bucket["outcomes"][status] += 1
            if status == "error":
                bucket["errors"][error_code] += 1
        if status == "scored":
            predicted, truth = score >= threshold, truths[identifier]
            key = ("tp" if predicted else "fn") if truth else ("fp" if predicted else "tn")
            for bucket in buckets:
                bucket["confusion"][key] += 1
            case_counts[identifier]["correct" if predicted == truth else "wrong"] += 1
        else:
            case_counts[identifier]["pending" if status == "pending" else "no_decision"] += 1
    # With exact row count and unique in-grid coordinates, the whole grid is covered.
    metrics = {key: [0, 0] for key in _case_bounds(1, 0, 0, 1)}
    positive_wrong, negative_wrong = [0, 0], [0, 0]
    positives = sum(truths.values())
    for identifier, counts in case_counts.items():
        bounds = _case_bounds(**counts)
        for key, pair in bounds.items():
            for index in (0, 1):
                metrics[key][index] += int(pair[index])
        target = positive_wrong if truths[identifier] else negative_wrong
        for index in (0, 1):
            target[index] += int(bounds["any_wrong_response"][index])
    case_metrics = {key: _pending_bounds(*pair, count) for key, pair in metrics.items()}
    case_metrics["positive_cases_with_any_negative_response"] = _pending_bounds(
        *positive_wrong, positives,
    )
    case_metrics["negative_cases_with_any_positive_response"] = _pending_bounds(
        *negative_wrong, count - positives,
    )
    state = ("incomplete" if total["outcomes"]["pending"] else
             "completed_with_errors" if total["outcomes"]["error"] else "completed")
    return {
        "state": state,
        "study": {"records": count, "unique_texts": len({r.text for r in records}),
                  "trials_per_record": trials, "positive_records": positives,
                  "negative_records": count - positives},
        "attempts": _summarize(total, count * trials),
        "per_trial": [{"trial": index + 1, **_summarize(bucket, count)}
                      for index, bucket in enumerate(per_trial)],
        "case_reliability": case_metrics,
    }


def write_trial_report(dataset: Path, plan: Path, outcomes: Path, output: Path) -> dict:
    report = evaluate_trials(dataset, plan, outcomes)
    raw = _json_bytes(report)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("trial report exceeds its byte limit")
    _write_new(output, raw)
    return report


def verify_trial_report(dataset: Path, plan: Path, outcomes: Path, report_path: Path) -> dict:
    expected = evaluate_trials(dataset, plan, outcomes)
    raw = read_regular_file(report_path, maximum=MAX_REPORT_BYTES, label="trial report")
    return {
        "schema": "lurebench-trial-verification-v1",
        "matches_replay": raw == _json_bytes(expected),
        "replayed_state": expected["state"], "sources": expected["sources"],
        "supplied_report_sha256": _sha(raw),
        "limitations": [
            "same_implementation_reproduction_not_independent_authentication",
            "matching_incomplete_or_failed_accounting_is_not_a_performance_pass",
        ],
    }
