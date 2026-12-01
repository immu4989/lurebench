"""Offline label-withheld handoff, not anonymization or a sequestered testbed.

Only the share directory is intended for an approved evaluator. The private plan
contains the random mapping secret and must stay with the labeled source dataset.
No transport, provider execution, label inference or automatic adjudication occurs.
"""

from __future__ import annotations

import hmac
import re
import secrets
import stat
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
from .receipts import canonical_json, loads_strict_json

REQUEST_SCHEMA = "lurebench-label-withheld-request-v1"
RESPONSE_SCHEMA = "lurebench-label-withheld-response-v1"
PLAN_SCHEMA = "lurebench-label-withheld-private-plan-v1"
MAX_PLAN_BYTES = 8192
_HEX = re.compile(r"[0-9a-f]{64}")
LIMITATIONS = [
    "message_bodies_are_unredacted_sensitive_inputs_not_anonymized",
    "withholding_fields_does_not_prevent_content_based_label_inference_or_contamination",
    "private_plan_and_labeled_dataset_must_not_be_shared_with_the_evaluator",
    "no_remote_execution_score_authentication_or_trusted_preregistration",
    "one_complete_outcome_per_record_not_an_independent_trial_protocol",
    "hashes_are_bindings_not_authentication_or_anonymization",
]


def _positive_class(task):
    return "fraud_lure" if task == "fraud" else "ai_authored"


def _identity(seed, record):
    material = canonical_json({"profile": REQUEST_SCHEMA, "id": record.id,
                               "text_sha256": _sha(record.text.encode("utf-8"))})
    return hmac.new(seed, material, "sha256").hexdigest()


def _documents(records, *, task, detector, seed):
    if (task not in ("fraud", "provenance") or not isinstance(detector, dict)
            or set(detector) != {"name", "context"}
            or not all(_bounded_name(value) for value in detector.values())
            or not isinstance(seed, bytes) or len(seed) != 32):
        raise ValueError("handoff requires a supported task, detector context and private seed")
    pairs = sorted(((_identity(seed, record), record) for record in records),
                   key=lambda pair: pair[0])
    if len({identifier for identifier, _ in pairs}) != len(pairs):
        raise ValueError("handoff identifiers collided")
    request = {"schema": REQUEST_SCHEMA, "task": task,
               "score_semantics": "positive_class_probability",
               "positive_class": _positive_class(task), "detector": detector,
               "records": [{"id": identifier, "text": record.text} for identifier, record in pairs]}
    request_raw = _json_bytes(request)
    template = {"schema": RESPONSE_SCHEMA, "task": task,
                "score_semantics": "positive_class_probability",
                "positive_class": _positive_class(task), "detector": detector,
                "request_sha256": _sha(request_raw),
                "records": [{"id": identifier, "text_sha256": _sha(record.text.encode("utf-8")),
                             "status": "pending", "score": None} for identifier, record in pairs]}
    return request_raw, _json_bytes(template), dict(pairs)


def prepare_handoff(dataset: Path, output: Path, *, task: str, name: str, context: str):
    records, digest = _dataset(dataset)
    seed = secrets.token_bytes(32)
    detector = {"name": name, "context": context}
    request, template, _ = _documents(records, task=task, detector=detector, seed=seed)
    plan = {"schema": PLAN_SCHEMA, "task": task, "detector": detector,
            "mapping_secret_hex": seed.hex(), "dataset_sha256": digest,
            "request_sha256": _sha(request), "template_sha256": _sha(template)}
    raw_plan = _json_bytes(plan)
    if len(raw_plan) > MAX_PLAN_BYTES:
        raise ValueError("private plan exceeds its byte limit")
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("handoff output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    (output / "private").mkdir(mode=0o700)
    (output / "share").mkdir(mode=0o700)
    _write_new(output / "share/request.json", request)
    _write_new(output / "share/response-template.json", template)
    # Publish the private plan last; a partial directory is not a valid handoff.
    _write_new(output / "private/plan.json", raw_plan)
    return {"schema": PLAN_SCHEMA, "records": len(records), "private_plan_sha256": _sha(raw_plan),
            "request_sha256": _sha(request), "limitations": list(LIMITATIONS)}


def _directory(path, expected):
    if (not stat.S_ISDIR(path.lstat().st_mode) or path.parent.is_symlink()
            or {item.name for item in path.iterdir()} != expected):
        raise ValueError("handoff directory must contain exactly the documented files")


def _reconstruct(dataset, bundle):
    bundle = Path(bundle)
    _directory(bundle, {"private", "share"})
    _directory(bundle / "private", {"plan.json"})
    _directory(bundle / "share", {"request.json", "response-template.json"})
    raw_plan = read_regular_file(bundle / "private/plan.json", maximum=MAX_PLAN_BYTES,
                                 label="private handoff plan", private=True)
    plan = loads_strict_json(raw_plan)
    if not isinstance(plan, dict) or set(plan) != {
        "schema", "task", "detector", "mapping_secret_hex", "dataset_sha256",
        "request_sha256", "template_sha256",
    } or plan["schema"] != PLAN_SCHEMA:
        raise ValueError("unsupported private handoff plan")
    for field in ("mapping_secret_hex", "dataset_sha256", "request_sha256", "template_sha256"):
        if not isinstance(plan[field], str) or not _HEX.fullmatch(plan[field]):
            raise ValueError("invalid private handoff identity")
    records, digest = _dataset(dataset)
    if digest != plan["dataset_sha256"]:
        raise ValueError("handoff does not bind these exact dataset bytes")
    request, template, mapping = _documents(records, task=plan["task"], detector=plan["detector"],
                                          seed=bytes.fromhex(plan["mapping_secret_hex"]))
    if _sha(request) != plan["request_sha256"] or _sha(template) != plan["template_sha256"]:
        raise ValueError("private handoff plan does not reproduce its declared bindings")
    supplied_request = read_regular_file(bundle / "share/request.json", maximum=MAX_PREDICTION_BYTES)
    supplied_template = read_regular_file(bundle / "share/response-template.json",
                                          maximum=MAX_PREDICTION_BYTES)
    matches = request == supplied_request and template == supplied_template
    return plan, _sha(raw_plan), mapping, matches


def verify_handoff(dataset: Path, bundle: Path):
    plan, plan_digest, mapping, matches = _reconstruct(dataset, bundle)
    return {"schema": "lurebench-label-withheld-verification-v1", "matches_replay": matches,
            "records": len(mapping), "private_plan_sha256": plan_digest,
            "request_sha256": plan["request_sha256"], "limitations": list(LIMITATIONS)}


def _converted(dataset, bundle, response):
    plan, plan_digest, mapping, matches = _reconstruct(dataset, bundle)
    if not matches:
        raise ValueError("retained shared handoff files changed")
    raw = read_regular_file(response, maximum=MAX_PREDICTION_BYTES, label="handoff response")
    value = loads_strict_json(raw)
    if not isinstance(value, dict) or set(value) != {
        "schema", "task", "score_semantics", "positive_class", "detector", "request_sha256", "records",
    } or value["schema"] != RESPONSE_SCHEMA:
        raise ValueError("unsupported handoff response")
    if (value["task"] != plan["task"] or value["detector"] != plan["detector"]
            or value["positive_class"] != _positive_class(plan["task"])
            or value["score_semantics"] != "positive_class_probability"
            or value["request_sha256"] != plan["request_sha256"]):
        raise ValueError("response does not match the retained task, detector and request")
    rows = value["records"]
    if not isinstance(rows, list) or len(rows) != len(mapping):
        raise ValueError("response must cover every handoff record exactly once")
    translated, seen = [], set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "text_sha256", "status", "score"}:
            raise ValueError("invalid handoff response row")
        identifier = row["id"]
        if not isinstance(identifier, str) or identifier not in mapping or identifier in seen:
            raise ValueError("duplicate or unknown handoff record identity")
        seen.add(identifier)
        record = mapping[identifier]
        translated.append({**row, "id": record.id})
    # Preserve every binding in the replay namespace, including raw response
    # bytes. Different handoffs cannot silently become the same observation.
    sources = {"dataset_sha256": plan["dataset_sha256"], "private_plan_sha256": plan_digest,
               "request_sha256": plan["request_sha256"], "response_sha256": _sha(raw)}
    output = {"schema": SCHEMA, "task": plan["task"],
              "score_semantics": "positive_class_probability", "dataset_sha256": plan["dataset_sha256"],
              "detector": {"name": plan["detector"]["name"],
                  "context": "label-withheld-v1:" + _sha(canonical_json(sources))},
              "records": sorted(translated, key=lambda row: row["id"])}
    converted = _json_bytes(output)
    # Reuse strict, complete score admission and text-key conflict rejection.
    # A changed dataset between reads is rejected by its exact digest binding.
    _admit_bytes(dataset, converted)
    report = {"schema": "lurebench-label-withheld-conversion-v1", "records": len(mapping),
              "sources": sources, "predictions_sha256": _sha(converted),
              "limitations": list(LIMITATIONS)}
    return converted, report


def convert_handoff(dataset: Path, bundle: Path, response: Path, output: Path):
    raw, report = _converted(dataset, bundle, response)
    _write_new(output, raw)
    return report


def verify_handoff_predictions(dataset: Path, bundle: Path, response: Path, predictions: Path):
    raw, report = _converted(dataset, bundle, response)
    supplied = read_regular_file(predictions, maximum=MAX_PREDICTION_BYTES, label="predictions")
    return {**report, "matches_replay": raw == supplied}
