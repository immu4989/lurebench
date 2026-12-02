"""Import individual Inspect epochs into a declared trial grid, without execution.

This separate profile does not relax the single-epoch, text-keyed prediction
bridge. Aggregate metrics and reductions are deliberately not used as evidence.
"""
from __future__ import annotations

from pathlib import Path

from .inspect_bridge import INSPECT_VERSION, MAX_LOG_BYTES, _count, _empty, _object, _probability
from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _bounded_name, _dataset, _json_bytes, _sha, _write_new
from .receipts import canonical_json, loads_strict_json
from .trials import MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES, OUTCOMES_SCHEMA, _plan

PROFILE = "lurebench-inspect-trials-v1"
REPORT_SCHEMA = "lurebench-inspect-trial-conversion-v1"
LIMITATIONS = [
    "complete_terminal_grid_only_not_partial_aborted_or_edited_run_support",
    "individual_samples_only_aggregate_metrics_and_reductions_not_validated_or_imported",
    "sample_errors_preserved_as_other_without_inferring_cause_from_private_diagnostics",
    "scores_model_configuration_plan_timing_and_run_identity_not_authenticated",
    "separate_epochs_not_proof_of_fresh_independent_attempts_or_cache_absence",
    "source_log_may_contain_sensitive_transcripts_keep_it_private",
    "no_model_execution_calibration_population_inference_or_deployment_approval",
    "quiescent_trusted_local_inputs_not_atomic_or_adversarial_filesystem_capture",
]


def _inputs(dataset: Path, plan: Path, log: Path) -> tuple[bytes, bytes, bytes]:
    return tuple(read_regular_file(path, maximum=limit, label=label) for path, limit, label in (
        (dataset, MAX_DATASET_BYTES, "trial dataset"),
        (plan, MAX_PLAN_BYTES, "trial plan"),
        (log, MAX_LOG_BYTES, "Inspect trial log"),
    ))


def _convert(dataset: Path, plan_path: Path, log: Path) -> tuple[bytes, bytes, dict]:
    source_raw = _inputs(dataset, plan_path, log)
    dataset_raw, plan_raw, log_raw = source_raw
    records, digest = _dataset(dataset)
    if digest != _sha(dataset_raw):
        raise ValueError("trial dataset changed during capture")
    plan = _plan(plan_raw, records, digest)
    value = _object(loads_strict_json(log_raw))
    _count(value.get("version"), 2)
    if (value.get("status") != "success" or value.get("error") is not None
            or value.get("invalidated", False) is not False):
        raise ValueError("Inspect trial profile requires a terminal successful run")
    for key in ("log_updates", "config_updates"):
        _empty(value.get(key))
    spec = _object(value.get("eval"))
    if _object(spec.get("packages")).get("inspect_ai") != INSPECT_VERSION:
        raise ValueError("Inspect producer version has not been reference-tested")
    if not all(_bounded_name(spec.get(key)) for key in ("model", "eval_id", "run_id")):
        raise ValueError("Inspect model and run identities must be declared")
    if spec["model"] != plan["detector"]["name"]:
        raise ValueError("Inspect model differs from the declared trial plan")
    if spec.get("shards") is not None:
        raise ValueError("merged Inspect shards require separate review")
    config = _object(spec.get("config"))
    _count(config.get("epochs"), plan["trials"])
    _count(config.get("retry_on_error"), 0)
    if (config.get("limit") is not None or config.get("sample_id") is not None
            or config.get("log_samples", True) is not True
            or config.get("score_on_error", False) is not False):
        raise ValueError("filtered, unlogged or score-on-error runs are unsupported")
    declaration = _object(_object(spec.get("metadata")).get("lurebench"))
    if set(declaration) != {
        "schema", "task", "scorer", "score_semantics", "dataset_sha256", "plan_sha256",
    } or (declaration.get("schema") != PROFILE or declaration.get("task") != plan["task"]
          or declaration.get("score_semantics") != "positive_class_probability"
          or declaration.get("dataset_sha256") != digest
          or declaration.get("plan_sha256") != _sha(plan_raw)
          or not _bounded_name(declaration.get("scorer"))):
        raise ValueError("Inspect trial declaration differs from the reviewed plan")
    if canonical_json(_object(value.get("metadata")).get("lurebench")) != canonical_json(declaration):
        raise ValueError("Inspect current and original trial declarations differ")
    expected = {r.id: r for r in records}
    dataset_spec = _object(spec.get("dataset"))
    _count(dataset_spec.get("samples"), len(records))
    if dataset_spec.get("sample_ids") is not None:
        identifiers = dataset_spec["sample_ids"]
        if (not isinstance(identifiers, list) or len(identifiers) != len(records)
                or not all(isinstance(identifier, str) for identifier in identifiers)
                or set(identifiers) != set(expected)):
            raise ValueError("Inspect dataset IDs differ from the declared trial cohort")
    slots = len(records) * plan["trials"]
    _count(value.get("total_samples"), slots)
    results = _object(value.get("results"))
    _count(results.get("total_samples"), slots)
    if results.get("logged_samples") is not None:
        _count(results["logged_samples"], slots)
    if results.get("early_stopping") is not None or "sample_reductions" in results:
        raise ValueError("early stopping and legacy reduction aliases require separate review")
    samples = value.get("samples")
    if not isinstance(samples, list) or len(samples) != slots:
        raise ValueError("every declared case and epoch must be retained exactly once")
    rows, errors = {}, 0
    text_digests = {r.id: _sha(r.text.encode("utf-8")) for r in records}
    for sample in samples:
        sample = _object(sample)
        identifier, epoch = sample.get("id"), sample.get("epoch")
        if (not isinstance(identifier, str) or identifier not in expected
                or type(epoch) is not int or not 1 <= epoch <= plan["trials"]
                or (identifier, epoch) in rows):
            raise ValueError("Inspect trial coordinates must be unique and within the plan")
        if sample.get("input") != expected[identifier].text:
            raise ValueError("Inspect trial input must equal the exact plain-text message")
        if sample.get("invalidation") is not None or sample.get("limit") is not None:
            raise ValueError("invalidated or limited samples require separate outcome semantics")
        _empty(sample.get("error_retries"))
        _empty(sample.get("model_fallbacks"))
        if "score" in sample or "transcript" in sample:
            raise ValueError("legacy Inspect sample aliases are unsupported")
        error = sample.get("error")
        if error is None:
            score = _probability(_object(sample.get("scores")).get(declaration["scorer"]))
            status, code = "scored", None
        else:
            error = _object(error)
            if not all(isinstance(error.get(key), str)
                       for key in ("message", "traceback", "traceback_ansi")):
                raise ValueError("Inspect sample error must retain native diagnostics")
            if sample.get("scores") not in (None, {}):
                raise ValueError("simultaneously scored and errored samples require review")
            # Do not guess timeout/refusal/abstention from arbitrary error prose.
            score, status, code = None, "error", "other"
            errors += 1
        rows[identifier, epoch] = {
            "id": identifier, "text_sha256": text_digests[identifier], "trial": epoch,
            "status": status, "score": score, "error_code": code,
        }
    _count(results.get("completed_samples"), slots - errors)
    outcomes = _json_bytes({
        "schema": OUTCOMES_SCHEMA, "plan_sha256": _sha(plan_raw),
        "outcomes": [rows[r.id, epoch] for r in records for epoch in range(1, plan["trials"] + 1)],
    })
    if len(outcomes) > MAX_OUTCOMES_BYTES:
        raise ValueError("Inspect trial outcomes exceed their byte limit")
    report = {
        "schema": REPORT_SCHEMA, "profile": PROFILE, "inspect_version": INSPECT_VERSION,
        "records": len(records), "trials": plan["trials"], "scheduled_observations": slots,
        "state": "completed_with_errors" if errors else "completed",
        "counts": {"scored": slots - errors, "error": errors, "abstained": 0, "pending": 0},
        "sources": {"dataset_sha256": digest, "plan_sha256": _sha(plan_raw),
                    "inspect_log_sha256": _sha(log_raw)},
        "outcomes_sha256": _sha(outcomes), "limitations": list(LIMITATIONS),
    }
    report_raw = _json_bytes(report)
    if _inputs(dataset, plan_path, log) != source_raw:
        raise ValueError("Inspect trial inputs changed during conversion")
    return outcomes, report_raw, report


def convert_inspect_trials(dataset: Path, plan: Path, log: Path, output: Path) -> dict:
    outcomes, report_raw, report = _convert(dataset, plan, log)
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("Inspect trial output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    _write_new(output / "outcomes.json", outcomes)
    _write_new(output / "conversion.json", report_raw)
    return report


def verify_inspect_trials(dataset: Path, plan: Path, log: Path, bundle: Path) -> dict:
    bundle = Path(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("Inspect trial bundle must be a regular directory")
    if {p.name for p in bundle.iterdir()} != {"outcomes.json", "conversion.json"}:
        raise ValueError("Inspect trial bundle has missing or unexpected files")
    def capture():
        return tuple(read_regular_file(bundle / name, maximum=maximum, label=name)
                     for name, maximum in (("outcomes.json", MAX_OUTCOMES_BYTES),
                                           ("conversion.json", MAX_PLAN_BYTES)))
    supplied = capture()
    outcomes, report_raw, report = _convert(dataset, plan, log)
    if capture() != supplied:
        raise ValueError("Inspect trial bundle changed during verification")
    return {**report, "matches_replay": supplied == (outcomes, report_raw)}
