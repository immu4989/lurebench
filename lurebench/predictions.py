"""Offline external predictions into existing, context-bound replay caches.

No vendor-specific score guessing, model construction, network calls or metric
selection. Hashes bind supplied bytes; they do not authenticate their author.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from .detectors.cache import _key
from .local_io import read_regular_file
from .probability import validate_score
from .receipts import canonical_json, loads_strict_json
from .schema import load_jsonl_with_digest

SCHEMA = "lurebench-predictions-v1"
IMPORT_SCHEMA = "lurebench-prediction-import-v1"
MAX_RECORDS = 10_000
MAX_PREDICTION_BYTES = 16 * 1024 * 1024
MAX_DATASET_BYTES = 64 * 1024 * 1024
LIMITATIONS = [
    "external_scores_and_detector_configuration_are_self_reported",
    "hashes_are_not_authentication_anonymization_or_preregistration",
    "no_vendor_score_conversion_or_calibration_validation",
    "same_text_must_have_the_same_outcome_for_text_keyed_replay",
    "cached_scores_are_not_new_independent_observations",
    "import_is_not_model_quality_deployment_safety_or_compliance_evidence",
]


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _bounded_name(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 256 and not any(
        ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value
    )


def _dataset(path: Path):
    records, digest = load_jsonl_with_digest(path, max_bytes=MAX_DATASET_BYTES)
    if not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("external prediction intake requires 1 through 10000 records")
    if len({r.id for r in records}) != len(records):
        raise ValueError("external prediction intake requires unique record IDs")
    if any(not r.text.strip() for r in records):
        raise ValueError("external prediction intake requires nonblank message text")
    return records, digest


def prediction_template(dataset: Path, *, task: str, name: str, context: str) -> dict:
    """Prepare a label/body-free template; pending is NOT an abstention."""
    if task not in ("fraud", "provenance") or not all(map(_bounded_name, (name, context))):
        raise ValueError("declare a supported task and bounded detector name/context")
    records, digest = _dataset(dataset)
    return {
        "schema": SCHEMA, "task": task, "score_semantics": "positive_class_probability",
        "dataset_sha256": digest, "detector": {"name": name, "context": context},
        "records": [{"id": r.id, "text_sha256": _sha(r.text.encode("utf-8")),
                     "status": "pending", "score": None} for r in records],
    }


def _json_bytes(value: dict) -> bytes:
    raw = canonical_json(value) + b"\n"
    if len(raw) > MAX_PREDICTION_BYTES:
        raise ValueError("prediction output exceeds its byte limit")
    loads_strict_json(raw)  # Every successful write must be restart-readable.
    return raw


def _write_new(path: Path, raw: bytes) -> None:
    """Private complete-file publication without replacing any existing entry.

    Hard-link publication requires local filesystem support and trusted parents.
    No directory-fsync or cross-file crash-transaction guarantee is made.
    """
    path = Path(path)
    if path.parent.is_symlink():
        raise ValueError("prediction output parent must not be a symlink")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".predictions-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)  # Fails for existing files, directories and dangling links.
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_prediction_template(dataset: Path, output: Path, **kwargs) -> dict:
    value = prediction_template(dataset, **kwargs)
    _write_new(output, _json_bytes(value))
    return {"schema": SCHEMA, "records": len(value["records"]), "status": "pending"}


def _admit(dataset: Path, predictions: Path) -> tuple[bytes, dict]:
    """Validate complete sources and construct cache bytes/receipt in memory."""
    raw = read_regular_file(predictions, maximum=MAX_PREDICTION_BYTES, label="predictions")
    return _admit_bytes(dataset, raw)


def _admit_bytes(dataset: Path, raw: bytes) -> tuple[bytes, dict]:
    """Shared admission for file imports and bounded offline format adapters."""
    if len(raw) > MAX_PREDICTION_BYTES:
        raise ValueError("predictions exceed the byte limit")
    try:
        value = loads_strict_json(raw)
    except ValueError:
        raise ValueError("predictions must be strict bounded UTF-8 JSON") from None
    if not isinstance(value, dict) or set(value) != {
        "schema", "task", "score_semantics", "dataset_sha256", "detector", "records",
    }:
        raise ValueError("prediction fields do not match version 1")
    if (value["schema"] != SCHEMA or value["task"] not in ("fraud", "provenance")
            or value["score_semantics"] != "positive_class_probability"):
        raise ValueError("unsupported prediction schema, task or score semantics")
    detector = value["detector"]
    if (not isinstance(detector, dict) or set(detector) != {"name", "context"}
            or not all(_bounded_name(v) for v in detector.values())):
        raise ValueError("declare a bounded detector name and experiment context")
    rows = value["records"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_RECORDS:
        raise ValueError("predictions require 1 through 10000 complete records")
    records, dataset_digest = _dataset(dataset)
    if value["dataset_sha256"] != dataset_digest:
        raise ValueError("predictions do not bind these exact dataset bytes")
    expected = {r.id: r for r in records}
    seen, by_text = set(), {}
    scored = 0
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id", "text_sha256", "status", "score"}:
            raise ValueError("prediction row fields do not match version 1")
        identifier = row["id"]
        if not isinstance(identifier, str) or identifier not in expected or identifier in seen:
            raise ValueError("predictions contain duplicate or unknown record IDs")
        seen.add(identifier)
        text = expected[identifier].text
        if row["text_sha256"] != _sha(text.encode("utf-8")):
            raise ValueError("prediction text binding does not match the dataset")
        score = validate_score(row["score"])
        if not ((row["status"] == "scored" and score is not None)
                or (row["status"] == "abstained" and score is None)):
            raise ValueError("all rows must be scored or explicitly abstained; pending/errors are not abstentions")
        if text in by_text and by_text[text] != score:
            raise ValueError("conflicting outcomes for identical text cannot enter a text-keyed cache")
        by_text[text] = score
        scored += score is not None
    if seen != set(expected):
        raise ValueError("predictions must cover every dataset record exactly once")
    sources = {"dataset_sha256": dataset_digest, "predictions_sha256": _sha(raw)}
    namespace = _sha(canonical_json({"schema": IMPORT_SCHEMA, "task": value["task"],
                                    "detector": detector, "sources": sources}))
    cache_name = f'{detector["name"]}\ncontext={namespace}'
    cache = {}
    for text, score in by_text.items():
        key = _key(cache_name, text)
        if key in cache:
            raise ValueError("distinct texts collide in the legacy replay-key format")
        cache[key] = score
    cache_bytes = _json_bytes(cache)
    receipt = {
        "schema": IMPORT_SCHEMA, "task": value["task"],
        "detector": {**detector, "namespace": namespace}, "sources": sources,
        "cache": {"file": "scores.json", "sha256": _sha(cache_bytes)},
        "counts": {"records": len(records), "unique_texts": len(by_text),
                   "scored_records": scored, "abstained_records": len(records) - scored},
        "limitations": list(LIMITATIONS),
    }
    return cache_bytes, receipt


def import_predictions(dataset: Path, predictions: Path, output: Path) -> dict:
    """Create a NEW private directory, publishing import.json last.

    Validate everything before creating outputs. An I/O failure can leave an
    incomplete directory; never reuse it or treat its cache alone as verified.
    """
    cache_bytes, receipt = _admit(dataset, predictions)
    receipt_bytes = _json_bytes(receipt)
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("import directory parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    _write_new(output / "scores.json", cache_bytes)
    _write_new(output / "import.json", receipt_bytes)
    return receipt


def verify_predictions(dataset: Path, predictions: Path, bundle: Path) -> dict:
    """Read-only, same-implementation reproduction of every supplied bundle byte."""
    bundle = Path(bundle)
    if (not stat.S_ISDIR(bundle.lstat().st_mode) or bundle.parent.is_symlink()
            or {p.name for p in bundle.iterdir()} != {"scores.json", "import.json"}):
        raise ValueError("expected exactly the two files in a non-symlink prediction import directory")
    cache_bytes, expected = _admit(dataset, predictions)
    supplied_cache = read_regular_file(bundle / "scores.json", maximum=MAX_PREDICTION_BYTES)
    supplied_receipt = read_regular_file(bundle / "import.json", maximum=64 * 1024)
    matches = cache_bytes == supplied_cache and _json_bytes(expected) == supplied_receipt
    return {"schema": "lurebench-prediction-import-verification-v1", "matches_replay": matches,
            "sources": expected["sources"], "limitations": [
                "same_implementation_reproduction_not_independent_authentication",
                "byte_equality_does_not_verify_external_scores_or_detector_identity",
            ]}
