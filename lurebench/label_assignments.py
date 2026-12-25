"""Separate private fraud-review assignments and exact response reconciliation.

The coordinator alone retains IDs and reviewer order. Random tokens separate
the two worksheets, not the underlying text. They are neither anonymization
nor proof that the reviewers acted independently.
"""

from __future__ import annotations

import re
import secrets
from pathlib import Path

from . import label_evidence as evidence
from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .receipts import loads_strict_json

ASSIGNMENT = "lurebench-label-assignment-v1"
RESPONSE = "lurebench-label-response-v1"
COORDINATOR = "lurebench-label-coordinator-v1"
SLOTS = ("first", "second")
MAX_BYTES = 16 * 1024 * 1024
MAX_TEXT_BYTES = 65536


def _private(path, *, allow_empty=False):
    return read_regular_file(Path(path), maximum=MAX_BYTES, private=True,
                             allow_empty=allow_empty, label="private review file")


def _recheck_dataset(dataset, digest):
    if _sha(read_regular_file(Path(dataset), maximum=MAX_DATASET_BYTES)) != digest:
        raise ValueError("dataset changed during review")


def _decode(raw, keys):
    try:
        return evidence._fields(loads_strict_json(raw), keys)
    except ValueError:
        raise ValueError("invalid private review document") from None


def _cohort(dataset):
    records, digest = evidence._load_dataset(Path(dataset))
    if any(len(r.text.encode("utf-8")) > MAX_TEXT_BYTES for r in records):
        raise ValueError("assignment message exceeds its byte limit")
    return records, digest


def _packet(mapping, texts, rubric, seen):
    if not isinstance(mapping, list) or len(mapping) != len(texts):
        raise ValueError("incomplete assignment mapping")
    identifiers, rows = set(), []
    for pair in mapping:
        evidence._fields(pair, {"token", "id"})
        token, identifier = pair["token"], pair["id"]
        if (not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token)
                or token in seen or not isinstance(identifier, str)
                or identifier not in texts or identifier in identifiers):
            raise ValueError("invalid or repeated assignment binding")
        seen.add(token)
        identifiers.add(identifier)
        rows.append({"token": token, "text": texts[identifier]})
    return _json_bytes({"schema": ASSIGNMENT, "task": "fraud", "rubric": rubric, "records": rows})


def prepare_label_assignments(dataset, output, *, reviewers, rubric, include_private_source=False):
    """Create two separate packets, blank response templates and a private mapping."""
    if include_private_source is not True:
        raise ValueError("assignments contain raw private text; explicit consent is required")
    evidence._review_controls(reviewers, rubric)
    records, digest = _cohort(dataset)
    texts = {r.id: r.text for r in records}
    coordinator = {
        "schema": COORDINATOR, "dataset_sha256": digest,
        "reviewers": list(reviewers), "rubric": rubric,
    }
    files, seen = {}, set(texts)
    for slot in SLOTS:
        mapping = [{"id": identifier, "token": secrets.token_hex(16)} for identifier in texts]
        secrets.SystemRandom().shuffle(mapping)
        coordinator[slot] = mapping
        packet = _packet(mapping, texts, rubric, seen)
        files[f"{slot}.json"] = packet
        files[f"{slot}-response.json"] = _json_bytes({
            "schema": RESPONSE, "assignment_sha256": _sha(packet),
            "records": [{"token": p["token"], "judgment": "unreviewed"} for p in mapping],
        })
    files["coordinator.json"] = _json_bytes(coordinator)
    _recheck_dataset(dataset, digest)
    directory = Path(output)
    if directory.parent.is_symlink():
        raise ValueError("unsafe review directory parent")
    directory.mkdir(mode=0o700)
    for name, raw in files.items():
        _write_new(directory / name, raw)
    if (set(directory.iterdir()) != {directory / name for name in files}
            or any(_private(directory / name) != raw for name, raw in files.items())):
        raise ValueError("assignment files changed during publication")
    _recheck_dataset(dataset, digest)
    return {
        "schema": "lurebench-label-assignments-export-v1", "records": len(records),
        "coordinator_sha256": _sha(files["coordinator.json"]),
        "first_sha256": _sha(files["first.json"]), "second_sha256": _sha(files["second.json"]),
        "contains_private_text": True, "independence_verified": False,
    }


def _judgments(raw, mapping, packet_digest):
    response = _decode(raw, {"schema", "assignment_sha256", "records"})
    rows = response["records"]
    if (response["schema"] != RESPONSE or response["assignment_sha256"] != packet_digest
            or not isinstance(rows, list) or len(rows) != len(mapping)):
        raise ValueError("response does not cover the expected assignment")
    remaining = {item["token"]: item["id"] for item in mapping}
    answers = {}
    for row in rows:
        evidence._fields(row, {"token", "judgment"})
        token, judgment = row["token"], row["judgment"]
        if (not isinstance(token, str) or token not in remaining
                or not isinstance(judgment, str) or judgment not in evidence.JUDGMENTS):
            raise ValueError("expected one supported judgment per assigned token")
        answers[remaining.pop(token)] = judgment
    return answers


def _reconcile(dataset, coordinator, first, second, destination, pin, *, verify):
    if not isinstance(pin, str) or not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("expected a lowercase coordinator digest")
    plan_raw = _private(coordinator)
    if _sha(plan_raw) != pin:
        raise ValueError("coordinator does not match the protected digest")
    plan = _decode(plan_raw, {"schema", "dataset_sha256", "reviewers", "rubric", *SLOTS})
    evidence._review_controls(plan["reviewers"], plan["rubric"])
    records, digest = _cohort(dataset)
    if plan["schema"] != COORDINATOR or plan["dataset_sha256"] != digest:
        raise ValueError("coordinator does not bind this dataset")
    texts = {r.id: r.text for r in records}
    seen = set(texts)
    answers = []
    supplied = _private(destination, allow_empty=True) if verify else None
    responses = (_private(first), _private(second))
    for slot, raw in zip(SLOTS, responses, strict=True):
        packet = _packet(plan[slot], texts, plan["rubric"], seen)
        answers.append(_judgments(raw, plan[slot], _sha(packet)))

    document = evidence._blank_document(records, digest, plan["reviewers"], plan["rubric"])
    for row in document["records"]:
        row["judgments"] = [response[row["id"]] for response in answers]
    coverage = evidence._account_document(document, records)["review_coverage"]
    expected = _json_bytes(document)
    _recheck_dataset(dataset, digest)
    if (_private(coordinator) != plan_raw or _private(first) != responses[0]
            or _private(second) != responses[1]):
        raise ValueError("review sources changed during reconciliation")
    if verify:
        if _private(destination, allow_empty=True) != supplied:
            raise ValueError("evidence changed during verification")
    else:
        _write_new(Path(destination), expected)
        supplied = _private(destination)
        if supplied != expected:
            raise ValueError("evidence changed during publication")
    return {
        "schema": "lurebench-label-response-replay-v1", "records": len(records),
        "coordinator_sha256": pin, "first_response_sha256": _sha(responses[0]),
        "second_response_sha256": _sha(responses[1]), "evidence_sha256": _sha(supplied),
        "matches_replay": supplied == expected, "coverage": coverage,
        "independence_verified": False,
    }


def merge_label_responses(dataset, coordinator, first, second, output, *,
                          expected_coordinator_sha256):
    """Create fresh label evidence, joining by private mappings, never by row or text."""
    return _reconcile(dataset, coordinator, first, second, output,
                      expected_coordinator_sha256, verify=False)


def verify_label_responses(dataset, coordinator, first, second, evidence, *,
                           expected_coordinator_sha256):
    """Rebuild the expected evidence and compare exact bytes without writing."""
    return _reconcile(dataset, coordinator, first, second, evidence,
                      expected_coordinator_sha256, verify=True)
