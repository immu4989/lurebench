"""Private repeated-trial handoff, not anonymization or verified execution.

Share only the explicitly approved share directory. Keep the labeled dataset,
original trial plan, mapping secret and converted outcomes with the assessor.
"""
from __future__ import annotations

import hmac
import re
import secrets
import tempfile
from pathlib import Path

from .handoff import _directory, _positive_class
from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _bounded_name, _dataset, _json_bytes, _sha, _write_new
from .receipts import canonical_json
from .trials import (
    MAX_OUTCOMES_BYTES,
    MAX_PLAN_BYTES,
    OUTCOMES_SCHEMA,
    _decode,
    _fields,
    _plan,
    evaluate_trials,
)

REQUEST_SCHEMA = "lurebench-trial-handoff-request-v1"
RESPONSE_SCHEMA = "lurebench-trial-handoff-response-v1"
PRIVATE_SCHEMA = "lurebench-trial-handoff-private-plan-v1"
CONVERSION_SCHEMA = "lurebench-trial-handoff-conversion-v1"
MAX_PRIVATE_BYTES = 8192
MAX_SHARED_BYTES = 16 * 1024 * 1024
_HEX = re.compile(r"[0-9a-f]{64}")
LIMITATIONS = [
    "shared_message_bodies_are_unredacted_not_anonymized_or_deidentified",
    "field_withholding_does_not_prevent_content_inference_or_contamination",
    "keep_dataset_trial_plan_mapping_secret_and_converted_outcomes_private",
    "detector_context_trial_count_and_duplicate_text_remain_visible",
    "all_scheduled_slots_required_pending_is_unfinished_not_silent_omission",
    "no_execution_authentication_freshness_independence_or_trusted_preregistration",
    "retained_hashes_are_bindings_not_proof_of_recipient_or_model_identity",
    "quiescent_trusted_inputs_not_atomic_capture_or_hostile_filesystem_safety",
    "no_population_inference_calibration_or_deployment_approval",
]


def _capture(dataset, plan, handoff=None, response=None):
    paths = {"dataset": (dataset, MAX_DATASET_BYTES, False),
             "trial_plan": (plan, MAX_PLAN_BYTES, False)}
    if handoff is not None:
        root = Path(handoff)
        _directory(root, {"private", "share"})
        _directory(root / "private", {"plan.json"})
        _directory(root / "share", {"request.json", "response-template.json"})
        paths.update(private_plan=(root / "private/plan.json", MAX_PRIVATE_BYTES, True),
                     request=(root / "share/request.json", MAX_SHARED_BYTES, False),
                     template=(root / "share/response-template.json", MAX_SHARED_BYTES, False))
    if response is not None:
        paths["response"] = (response, MAX_SHARED_BYTES, False)
    return {key: read_regular_file(Path(path), maximum=limit, private=private,
                                   label="trial handoff evidence") for key, (path, limit, private) in paths.items()}


def _source(raw):
    with tempfile.TemporaryDirectory(prefix="lure-trial-handoff-") as temporary:
        path = Path(temporary) / "dataset.jsonl"
        _write_new(path, raw["dataset"])
        records, digest = _dataset(path)
    return records, _plan(raw["trial_plan"], records, digest)


def _identity(seed, record, plan_digest):
    return hmac.new(seed, canonical_json({"profile": REQUEST_SCHEMA, "id": record.id,
        "text_sha256": _sha(record.text.encode("utf-8")), "trial_plan_sha256": plan_digest}), "sha256").hexdigest()


def _documents(records, plan, plan_digest, seed):
    pairs = sorted(((_identity(seed, record, plan_digest), record) for record in records), key=lambda pair: pair[0])
    if len({identifier for identifier, _ in pairs}) != len(pairs):
        raise ValueError("trial handoff identifiers collided")
    common = {"task": plan["task"], "positive_class": _positive_class(plan["task"]),
              "score_semantics": "positive_class_probability", "detector": plan["detector"],
              "trials": plan["trials"]}
    request = _json_bytes({"schema": REQUEST_SCHEMA, **common,
                          "records": [{"id": identifier, "text": record.text} for identifier, record in pairs]})
    template = _json_bytes({"schema": RESPONSE_SCHEMA, **common, "request_sha256": _sha(request),
        "outcomes": [{"id": identifier, "text_sha256": _sha(record.text.encode("utf-8")), "trial": trial,
                      "status": "pending", "score": None, "error_code": None}
                     for identifier, record in pairs for trial in range(1, plan["trials"] + 1)]})
    if max(len(request), len(template)) > MAX_SHARED_BYTES:
        raise ValueError("trial handoff share exceeds its byte limit")
    return request, template, dict(pairs)


def _summary(plan, private_raw, request):
    return {"records": plan["records"], "trials": plan["trials"],
            "scheduled_observations": plan["records"] * plan["trials"],
            "private_plan_sha256": _sha(private_raw), "request_sha256": _sha(request),
            "limitations": list(LIMITATIONS)}


def admit_trial_handoff_request(request_raw: bytes, template_raw: bytes):
    """Admit shared evaluator inputs without the assessor's labels or mapping.

    This validates an unsigned request and full pending template, not their
    relationship to private source evidence. It never executes message content.
    Returned objects are freshly parsed from the supplied bounded bytes.
    """
    if any(not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_SHARED_BYTES
           for raw in (request_raw, template_raw)):
        raise ValueError("shared handoff input exceeds its bytes profile")
    fields = {"schema", "task", "positive_class", "score_semantics", "detector", "trials", "records"}
    request = _fields(_decode(request_raw), fields)
    if (request["schema"] != REQUEST_SCHEMA or request["task"] not in ("fraud", "provenance")
            or request["positive_class"] != _positive_class(request["task"])
            or request["score_semantics"] != "positive_class_probability"):
        raise ValueError("unsupported shared handoff task or score semantics")
    detector = _fields(request["detector"], {"name", "context"})
    if not all(_bounded_name(item) for item in detector.values()):
        raise ValueError("shared detector declaration must be bounded")
    records, trials = request["records"], request["trials"]
    if (not isinstance(records, list) or not 1 <= len(records) <= 10000 or type(trials) is not int
            or not 2 <= trials <= 100 or len(records) * trials > 50000):
        raise ValueError("shared handoff grid exceeds its work profile")
    digests = {}
    for row in records:
        _fields(row, {"id", "text"})
        identifier, body = row["id"], row["text"]
        if (not isinstance(identifier, str) or not _HEX.fullmatch(identifier) or identifier in digests
                or not isinstance(body, str) or not body.strip()):
            raise ValueError("shared handoff needs unique opaque IDs and nonblank message text")
        digests[identifier] = _sha(body.encode("utf-8"))
    template = _fields(_decode(template_raw), (fields - {"records"}) | {"request_sha256", "outcomes"})
    expected_header = {key: request[key] for key in fields - {"schema", "records"}}
    expected_header.update(schema=RESPONSE_SCHEMA, request_sha256=_sha(request_raw))
    if canonical_json({key: template[key] for key in template if key != "outcomes"}) != canonical_json(expected_header):
        raise ValueError("pending template does not bind this exact shared request")
    rows = template["outcomes"]
    if not isinstance(rows, list) or len(rows) != len(records) * trials:
        raise ValueError("pending template must cover every scheduled coordinate")
    seen = set()
    for row in rows:
        _fields(row, {"id", "text_sha256", "trial", "status", "score", "error_code"})
        identifier, trial = row["id"], row["trial"]
        if (not isinstance(identifier, str) or identifier not in digests or type(trial) is not int
                or not 1 <= trial <= trials or (identifier, trial) in seen
                or row["text_sha256"] != digests[identifier] or row["status"] != "pending"
                or row["score"] is not None or row["error_code"] is not None):
            raise ValueError("shared response template must contain every distinct pending slot")
        seen.add((identifier, trial))
    return request, template


def prepare_trial_handoff(dataset, plan_path, output):
    raw = _capture(dataset, plan_path)
    records, plan = _source(raw)
    seed = secrets.token_bytes(32)
    request, template, _ = _documents(records, plan, _sha(raw["trial_plan"]), seed)
    private_raw = _json_bytes({"schema": PRIVATE_SCHEMA, "mapping_secret_hex": seed.hex(),
        "dataset_sha256": _sha(raw["dataset"]), "trial_plan_sha256": _sha(raw["trial_plan"]),
        "request_sha256": _sha(request), "template_sha256": _sha(template)})
    if len(private_raw) > MAX_PRIVATE_BYTES:
        raise ValueError("trial handoff private plan exceeds its byte limit")
    if _capture(dataset, plan_path) != raw:
        raise ValueError("trial handoff sources changed during preparation")
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("trial handoff output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    (output / "share").mkdir(mode=0o700)
    (output / "private").mkdir(mode=0o700)
    _write_new(output / "share/request.json", request)
    _write_new(output / "share/response-template.json", template)
    _write_new(output / "private/plan.json", private_raw)
    return {"schema": PRIVATE_SCHEMA, **_summary(plan, private_raw, request)}


def _reconstruct(raw):
    records, plan = _source(raw)
    private = _fields(_decode(raw["private_plan"]), {"schema", "mapping_secret_hex", "dataset_sha256",
                     "trial_plan_sha256", "request_sha256", "template_sha256"})
    if private["schema"] != PRIVATE_SCHEMA or any(
        not isinstance(private[key], str) or not _HEX.fullmatch(private[key]) for key in private if key != "schema"
    ):
        raise ValueError("unsupported private trial handoff identity")
    if private["dataset_sha256"] != _sha(raw["dataset"]) or private["trial_plan_sha256"] != _sha(raw["trial_plan"]):
        raise ValueError("trial handoff does not bind these exact source bytes")
    request, template, mapping = _documents(records, plan, _sha(raw["trial_plan"]),
                                          bytes.fromhex(private["mapping_secret_hex"]))
    if private["request_sha256"] != _sha(request) or private["template_sha256"] != _sha(template):
        raise ValueError("trial handoff private bindings do not reproduce")
    return records, plan, mapping, request == raw["request"] and template == raw["template"]


def verify_trial_handoff(dataset, plan_path, handoff):
    raw = _capture(dataset, plan_path, handoff)
    _, plan, _, matches = _reconstruct(raw)
    if _capture(dataset, plan_path, handoff) != raw:
        raise ValueError("trial handoff changed during verification")
    return {"schema": "lurebench-trial-handoff-verification-v1", "matches_replay": matches,
            **_summary(plan, raw["private_plan"], raw["request"])}


def _converted(dataset, plan_path, handoff, response):
    raw = _capture(dataset, plan_path, handoff, response)
    records, plan, mapping, matches = _reconstruct(raw)
    if not matches:
        raise ValueError("retained trial handoff share changed")
    expected = _decode(raw["template"])
    value = _fields(_decode(raw["response"]), set(expected))
    if canonical_json({key: value[key] for key in value if key != "outcomes"}) != canonical_json(
        {key: expected[key] for key in expected if key != "outcomes"}
    ):
        raise ValueError("trial response differs from the declared task, detector or request")
    rows = value["outcomes"]
    if not isinstance(rows, list) or len(rows) != len(records) * plan["trials"]:
        raise ValueError("trial response requires every scheduled coordinate")
    translated = []
    for row in rows:
        row = _fields(row, {"id", "text_sha256", "trial", "status", "score", "error_code"})
        if not isinstance(row["id"], str) or row["id"] not in mapping:
            raise ValueError("unknown trial handoff identity")
        translated.append({**row, "id": mapping[row["id"]].id})
    outcomes = {"schema": OUTCOMES_SCHEMA, "plan_sha256": _sha(raw["trial_plan"]), "outcomes": translated}
    # Validate the complete grid through the existing evaluator, from private
    # captured bytes, before sorting coordinates or publishing converted data.
    with tempfile.TemporaryDirectory(prefix="lure-trial-handoff-conversion-") as temporary:
        staged = Path(temporary)
        for name, payload in (("dataset", raw["dataset"]), ("plan", raw["trial_plan"]),
                              ("outcomes", _json_bytes(outcomes))):
            _write_new(staged / name, payload)
        evaluated = evaluate_trials(staged / "dataset", staged / "plan", staged / "outcomes")
    order = {record.id: index for index, record in enumerate(records)}
    translated.sort(key=lambda row: (order[row["id"]], row["trial"]))
    converted = _json_bytes(outcomes)
    if len(converted) > MAX_OUTCOMES_BYTES:
        raise ValueError("converted trial outcomes exceed byte limit")
    report = {"schema": CONVERSION_SCHEMA, "state": evaluated["state"],
              "records": len(records), "trials": plan["trials"], "scheduled_observations": len(translated),
              "counts": evaluated["attempts"]["outcomes"],
              "sources": {key + "_sha256": _sha(payload) for key, payload in raw.items()},
              "outcomes_sha256": _sha(converted), "limitations": list(LIMITATIONS)}
    report_raw = _json_bytes(report)
    if len(report_raw) > MAX_PLAN_BYTES:
        raise ValueError("trial conversion receipt exceeds its byte limit")
    if _capture(dataset, plan_path, handoff, response) != raw:
        raise ValueError("trial handoff evidence changed during conversion")
    return converted, report_raw, report


def convert_trial_handoff(dataset, plan_path, handoff, response, output):
    if Path(output).resolve().is_relative_to(Path(handoff).resolve()):
        raise ValueError("converted output must stay outside the retained handoff")
    converted, receipt, report = _converted(dataset, plan_path, handoff, response)
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("trial conversion parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    _write_new(output / "outcomes.json", converted)
    _write_new(output / "conversion.json", receipt)
    return report


def verify_trial_handoff_outcomes(dataset, plan_path, handoff, response, bundle):
    bundle = Path(bundle)
    def capture():
        _directory(bundle, {"outcomes.json", "conversion.json"})
        return tuple(read_regular_file(bundle / name, maximum=limit, label="trial handoff conversion")
                     for name, limit in (("outcomes.json", MAX_OUTCOMES_BYTES), ("conversion.json", MAX_PLAN_BYTES)))
    supplied = capture()
    converted, receipt, report = _converted(dataset, plan_path, handoff, response)
    if capture() != supplied:
        raise ValueError("trial conversion changed during verification")
    return {**report, "matches_replay": supplied == (converted, receipt)}
