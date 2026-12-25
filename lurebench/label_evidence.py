"""Private, source-bound evidence for finite reference-label sensitivity.

Review judgments are supplied assertions, not authenticated truth. Preparation
never infers a judgment from the dataset's stored labels. Agreement narrows the
working reference choices; every other pair leaves both binary labels allowed.
"""

from __future__ import annotations

from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_RECORDS, _bounded_name, _dataset, _json_bytes, _sha, _write_new
from .receipts import loads_strict_json

SCHEMA = "lurebench-label-evidence-v1"
POLICY = "two-reviewer-agreement-v1"
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
JUDGMENTS = ("benign", "fraud", "uncertain", "unreviewed")


def _name(value):
    return _bounded_name(value) and not any(0x80 <= ord(char) <= 0x9F for char in value)


def _fields(value: object, expected: set[str]) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("label evidence fields do not match version 1")
    return value


def _review_controls(reviewers: object, rubric: object) -> None:
    if (not isinstance(reviewers, list) or len(reviewers) != 2
            or not all(_name(name) for name in reviewers)
            or reviewers[0] == reviewers[1]):
        raise ValueError("label evidence requires two distinct bounded reviewer names")
    if not _name(rubric):
        raise ValueError("label evidence requires a bounded nonblank rubric identifier")


def _load_dataset(dataset: Path):
    try:
        records, digest = _dataset(dataset)
    except (ValueError, TypeError):
        raise ValueError("label evidence requires a valid bounded dataset with unique IDs") from None
    # Dataset admission permits longer IDs for other workflows. This contract
    # additionally requires nonblank, control-free IDs of at most 256 characters.
    if any(not _name(record.id) for record in records):
        raise ValueError("label evidence requires bounded nonblank dataset IDs")
    return records, digest


def prepare_label_evidence(
    dataset: Path, output: Path, *, reviewers: list[str], rubric: str,
) -> dict:
    """Publish a new private, canonical, wholly unreviewed evidence document.

    Existing destination entries are never replaced. The supplied names and
    rubric identify the declared review process but do not authenticate it.
    """
    _review_controls(reviewers, rubric)
    records, digest = _load_dataset(dataset)
    document = _blank_document(records, digest, reviewers, rubric)
    raw = _json_bytes(document)
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("label evidence exceeds its byte limit")
    _write_new(output, raw)
    return document


def _blank_document(records, digest, reviewers, rubric):
    return {
        "schema": SCHEMA,
        "task": "fraud",
        "policy": POLICY,
        "dataset_sha256": digest,
        "reviewers": list(reviewers),
        "rubric": rubric,
        "records": [
            {"id": record.id, "text_sha256": _sha(record.text.encode("utf-8")),
             "judgments": ["unreviewed", "unreviewed"]}
            for record in records
        ],
    }


def load_label_evidence(dataset: Path, evidence: Path) -> dict:
    """Admit complete exact source bindings and account for every review pair.

    Record order is immaterial, but IDs must cover the dataset exactly once.
    Unreviewed judgments take category precedence over uncertain judgments;
    only two matching binary judgments imply a singleton allowed reference.
    """
    raw = read_regular_file(evidence, maximum=MAX_EVIDENCE_BYTES, label="label evidence")
    try:
        document = loads_strict_json(raw)
    except ValueError:
        raise ValueError("label evidence must be strict bounded UTF-8 JSON") from None
    document = _fields(document, {
        "schema", "task", "policy", "dataset_sha256", "reviewers", "rubric", "records",
    })
    if (document["schema"] != SCHEMA or document["task"] != "fraud"
            or document["policy"] != POLICY):
        raise ValueError("unsupported label evidence schema, task or policy")
    _review_controls(document["reviewers"], document["rubric"])
    rows = document["records"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_RECORDS:
        raise ValueError("label evidence requires 1 through 10000 complete records")
    records, dataset_digest = _load_dataset(dataset)
    if document["dataset_sha256"] != dataset_digest:
        raise ValueError("label evidence does not bind these exact dataset bytes")
    return _account_document(document, records)


def _account_document(document, records):
    """Use the same ID checks and pair accounting for loaded and merged rows."""
    rows = document["records"]
    if len(rows) != len(records):
        raise ValueError("label evidence must cover every dataset record exactly once")
    expected = {record.id: _sha(record.text.encode("utf-8")) for record in records}
    allowed_labels = {}
    coverage = {
        "records": len(records),
        "agreed_benign": 0,
        "agreed_fraud": 0,
        "disagreed": 0,
        "uncertain": 0,
        "unreviewed": 0,
        "pairs": {f"{first}/{second}": 0 for first in JUDGMENTS for second in JUDGMENTS},
    }
    for row in rows:
        row = _fields(row, {"id", "text_sha256", "judgments"})
        identifier = row["id"]
        if (not _name(identifier) or identifier not in expected
                or identifier in allowed_labels):
            raise ValueError("label evidence contains duplicate or unknown record IDs")
        if row["text_sha256"] != expected[identifier]:
            raise ValueError("label evidence text binding does not match the dataset")
        judgments = row["judgments"]
        if (not isinstance(judgments, list) or len(judgments) != 2
                or any(not isinstance(state, str) or state not in JUDGMENTS
                       for state in judgments)):
            raise ValueError("label evidence requires two supported judgment states per record")
        first, second = judgments
        coverage["pairs"][f"{first}/{second}"] += 1
        if "unreviewed" in judgments:
            category, labels = "unreviewed", [0, 1]
        elif "uncertain" in judgments:
            category, labels = "uncertain", [0, 1]
        elif first != second:
            category, labels = "disagreed", [0, 1]
        elif first == "benign":
            category, labels = "agreed_benign", [0]
        else:
            category, labels = "agreed_fraud", [1]
        coverage[category] += 1
        allowed_labels[identifier] = labels
    if set(allowed_labels) != set(expected):
        raise ValueError("label evidence must cover every dataset record exactly once")
    return {
        "document": document,
        "allowed_labels": allowed_labels,
        "review_coverage": coverage,
    }
