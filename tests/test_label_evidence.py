"""Independent, synthetic checks of the frozen two-reviewer evidence contract."""

import copy
import hashlib
import json
import os
import stat
import subprocess
import sys

import pytest

from lurebench import label_evidence as evidence

STATES = ("benign", "fraud", "uncertain", "unreviewed")
PAIR_KEYS = tuple(f"{first}/{second}" for first in STATES for second in STATES)
DOCUMENT_FIELDS = (
    "schema", "task", "policy", "dataset_sha256", "reviewers", "rubric", "records",
)
ROW_FIELDS = ("id", "text_sha256", "judgments")
CATEGORIES = ("agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed")
REVIEWERS = ["synthetic-reviewer-a", "synthetic-reviewer-b"]
RUBRIC = "synthetic-rubric-v1"

# A literal oracle keeps the admission policy independent of producer helpers.
PAIR_ORACLE = [
    ("benign", "benign", [0], "agreed_benign"),
    ("benign", "fraud", [0, 1], "disagreed"),
    ("benign", "uncertain", [0, 1], "uncertain"),
    ("benign", "unreviewed", [0, 1], "unreviewed"),
    ("fraud", "benign", [0, 1], "disagreed"),
    ("fraud", "fraud", [1], "agreed_fraud"),
    ("fraud", "uncertain", [0, 1], "uncertain"),
    ("fraud", "unreviewed", [0, 1], "unreviewed"),
    ("uncertain", "benign", [0, 1], "uncertain"),
    ("uncertain", "fraud", [0, 1], "uncertain"),
    ("uncertain", "uncertain", [0, 1], "uncertain"),
    ("uncertain", "unreviewed", [0, 1], "unreviewed"),
    ("unreviewed", "benign", [0, 1], "unreviewed"),
    ("unreviewed", "fraud", [0, 1], "unreviewed"),
    ("unreviewed", "uncertain", [0, 1], "unreviewed"),
    ("unreviewed", "unreviewed", [0, 1], "unreviewed"),
]


def _case(index=0, **changes):
    value = {
        "id": f"synthetic-{index}",
        "text": f"Synthetic café 東京 message {index}\nSecond line.",
        "label": index % 2,
        "source": "human" if index % 2 else "ai",
        "typology": "phishing" if index % 2 else "benign",
        "meta": {"owner": "SYNTHETIC-PRIVATE-OWNER", "family_id": "synthetic-family"},
    }
    value.update(changes)
    return value


def _write_dataset(path, cases):
    # Comments, CRLF and escaped Unicode must contribute to the exact raw digest.
    raw = b"// synthetic dataset; no external records\r\n\r\n"
    raw += b"".join(json.dumps(row, ensure_ascii=True).encode("utf-8") + b"\r\n"
                    for row in cases)
    path.write_bytes(raw)
    return path


def _document(dataset, cases):
    return {
        "schema": "lurebench-label-evidence-v1",
        "task": "fraud",
        "policy": "two-reviewer-agreement-v1",
        "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "reviewers": list(REVIEWERS),
        "rubric": RUBRIC,
        "records": [
            {"id": row["id"],
             "text_sha256": hashlib.sha256(row["text"].encode("utf-8")).hexdigest(),
             "judgments": ["unreviewed", "unreviewed"]}
            for row in cases
        ],
    }


def _canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _write_evidence(path, document):
    # Escape surrogates too: malformed Unicode belongs at the loader boundary.
    path.write_bytes(json.dumps(document, ensure_ascii=True).encode("utf-8"))
    path.chmod(0o600)
    return path


def _snapshot(*paths):
    return {path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode,
                   path.stat().st_ino) for path in paths}


def _assert_coverage(coverage, counts, pairs):
    assert coverage == {"records": sum(counts), **dict(zip(CATEGORIES, counts, strict=True)),
                        "pairs": pairs}
    assert tuple(coverage["pairs"]) == PAIR_KEYS
    assert all(type(coverage[key]) is int for key in ("records", *CATEGORIES))
    assert all(type(count) is int for count in coverage["pairs"].values())
    assert sum(coverage["pairs"].values()) == coverage["records"]


@pytest.fixture
def inputs(tmp_path):
    cases = [_case(0, id="case-z"), _case(1, id="case-a"),
             _case(2, id="case-m", text="Synthetic shared text"),
             _case(3, id="case-q", text="Synthetic shared text")]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    document = _document(dataset, cases)
    sidecar = _write_evidence(tmp_path / "evidence.json", document)
    return dataset, sidecar, cases, document


def test_prepare_returns_exact_unreviewed_canonical_document_without_label_leakage(inputs, tmp_path):
    dataset, _, cases, expected = inputs
    output = tmp_path / "prepared.json"
    before = _snapshot(dataset)
    reviewers = list(REVIEWERS)
    actual = evidence.prepare_label_evidence(dataset, output, reviewers=reviewers, rubric=RUBRIC)
    assert actual == expected
    assert output.read_bytes() == _canonical(expected)
    assert set(actual) == set(DOCUMENT_FIELDS)
    assert [row["id"] for row in actual["records"]] == [row["id"] for row in cases]
    assert all(set(row) == set(ROW_FIELDS) for row in actual["records"])
    assert all(row["judgments"] == ["unreviewed", "unreviewed"] for row in actual["records"])
    assert "SYNTHETIC-PRIVATE-OWNER" not in output.read_text()
    assert all(row["text"] not in output.read_text() for row in cases)
    assert _snapshot(dataset) == before
    assert reviewers == REVIEWERS
    reviewers[0] = "changed-after-preparation"
    assert actual["reviewers"] == REVIEWERS


def test_preparation_does_not_infer_judgments_from_labels_or_provenance(inputs, tmp_path):
    dataset, _, cases, _ = inputs
    first = evidence.prepare_label_evidence(dataset, tmp_path / "first.json",
                                            reviewers=REVIEWERS, rubric=RUBRIC)
    flipped = copy.deepcopy(cases)
    for row in flipped:
        row["label"] = 1 - row["label"]
        row["typology"] = "phishing" if row["label"] else "benign"
        row["source"] = "human" if row["source"] == "ai" else "ai"
    other = _write_dataset(tmp_path / "flipped.jsonl", flipped)
    second = evidence.prepare_label_evidence(other, tmp_path / "second.json",
                                             reviewers=REVIEWERS, rubric=RUBRIC)
    assert first["records"] == second["records"]
    assert first["dataset_sha256"] != second["dataset_sha256"]
    assert first["records"][2]["text_sha256"] == first["records"][3]["text_sha256"]


@pytest.mark.parametrize("first,second,allowed,category", PAIR_ORACLE,
                         ids=[f"{row[0]}/{row[1]}" for row in PAIR_ORACLE])
def test_each_reviewer_pair_has_exact_allowed_labels_and_zero_filled_coverage(
    tmp_path, first, second, allowed, category,
):
    cases = [_case()]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    document = _document(dataset, cases)
    document["records"][0]["judgments"] = [first, second]
    sidecar = _write_evidence(tmp_path / "evidence.json", document)
    before = _snapshot(dataset, sidecar)
    result = evidence.load_label_evidence(dataset, sidecar)
    assert set(result) == {"document", "allowed_labels", "review_coverage"}
    assert result["document"] == document
    assert result["allowed_labels"] == {"synthetic-0": allowed}
    assert all(type(label) is int for label in result["allowed_labels"]["synthetic-0"])
    _assert_coverage(result["review_coverage"], [int(key == category) for key in CATEGORIES],
                     {key: int(key == f"{first}/{second}") for key in PAIR_KEYS})
    assert _snapshot(dataset, sidecar) == before


def test_all_pairs_reconcile_with_asymmetric_counts_and_reordered_rows(tmp_path):
    cases = [_case(index) for index in range(136)]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    document = _document(dataset, cases)
    expected_allowed = {}
    offset = 0
    for count, (first, second, allowed, _) in enumerate(PAIR_ORACLE, 1):
        for row in document["records"][offset:offset + count]:
            row["judgments"] = [first, second]
            expected_allowed[row["id"]] = list(allowed)
        offset += count
    document["records"].reverse()
    # Reviewer names are identifiers, never keys in the state matrix.
    document["reviewers"] = ["unreviewed", "benign"]
    sidecar = _write_evidence(tmp_path / "evidence.json", document)
    before = _snapshot(dataset, sidecar)
    result = evidence.load_label_evidence(dataset, sidecar)
    assert result["document"] == document
    assert result["allowed_labels"] == expected_allowed
    _assert_coverage(result["review_coverage"], [1, 6, 7, 40, 82],
                     dict(zip(PAIR_KEYS, range(1, 17), strict=True)))
    assert _snapshot(dataset, sidecar) == before


def test_loader_accepts_noncanonical_json_and_preserves_every_unreviewed_record(inputs):
    dataset, sidecar, cases, document = inputs
    sidecar.write_bytes(b" \n" + json.dumps(document, indent=3).encode() + b"\t\n")
    before = _snapshot(dataset, sidecar)
    result = evidence.load_label_evidence(dataset, sidecar)
    assert result["document"] == document
    assert result["allowed_labels"] == {row["id"]: [0, 1] for row in cases}
    _assert_coverage(result["review_coverage"], [0, 0, 0, 0, 4],
                     {key: 4 if key == "unreviewed/unreviewed" else 0 for key in PAIR_KEYS})
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("mutation", ["missing", "extra", "duplicate", "unknown", "empty"])
def test_loader_requires_complete_unique_id_coverage(inputs, mutation):
    dataset, sidecar, _, document = inputs
    rows = document["records"]
    if mutation == "missing":
        rows.pop()
    elif mutation == "extra":
        rows.append(copy.deepcopy(rows[0]))
    elif mutation == "duplicate":
        rows[1] = copy.deepcopy(rows[0])
    elif mutation == "unknown":
        rows[0]["id"] = "not-in-the-synthetic-dataset"
    else:
        rows.clear()
    _write_evidence(sidecar, document)
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("change", ["newline", "comment", "line_endings", "label", "text", "metadata"])
def test_dataset_digest_binds_exact_bytes_not_just_ids_and_text(inputs, change):
    dataset, sidecar, cases, _ = inputs
    raw = dataset.read_bytes()
    if change == "newline":
        dataset.write_bytes(raw + b"\n")
    elif change == "comment":
        dataset.write_bytes(raw + b"// another synthetic comment\n")
    elif change == "line_endings":
        dataset.write_bytes(raw.replace(b"\r\n", b"\n"))
    else:
        if change == "label":
            cases[0].update(label=1, typology="phishing")
        elif change == "text":
            cases[0]["text"] += " "
        else:
            cases[0]["meta"]["new"] = "synthetic extension"
        _write_dataset(dataset, cases)
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("field", ["dataset_sha256", "text_sha256"])
@pytest.mark.parametrize("bad", [None, True, 1, [], {}, "", "0" * 63, "0" * 65,
                                  "g" * 64, "0" * 64, "uppercase", "trailing-newline"],
                         ids=["null", "boolean", "integer", "array", "object", "empty",
                              "short", "long", "nonhex", "different", "uppercase", "newline"])
def test_digest_values_require_exact_lowercase_sha256(inputs, field, bad):
    dataset, sidecar, _, document = inputs
    target = document if field == "dataset_sha256" else document["records"][0]
    if bad == "uppercase":
        bad = target[field].upper()
    elif bad == "trailing-newline":
        bad = target[field] + "\n"
    target[field] = bad
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


def test_text_digests_are_bound_to_ids_not_row_positions(inputs):
    dataset, sidecar, _, document = inputs
    first, second = document["records"][:2]
    first["text_sha256"], second["text_sha256"] = second["text_sha256"], first["text_sha256"]
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


def test_unicode_text_hashes_do_not_normalize_or_trim(tmp_path):
    texts = ["Synthetic café", "Synthetic cafe\u0301", "Synthetic café ", " Synthetic café"]
    cases = [_case(index, text=text) for index, text in enumerate(texts)]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    output = tmp_path / "evidence.json"
    document = evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    digests = [hashlib.sha256(text.encode("utf-8")).hexdigest() for text in texts]
    assert len(set(digests)) == 4
    assert [row["text_sha256"] for row in document["records"]] == digests
    assert evidence.load_label_evidence(dataset, output)["document"] == document


@pytest.mark.parametrize("scope,field", [("document", key) for key in DOCUMENT_FIELDS]
                         + [("record", key) for key in ROW_FIELDS])
def test_missing_fields_reject(inputs, scope, field):
    dataset, sidecar, _, document = inputs
    target = document if scope == "document" else document["records"][0]
    target.pop(field)
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("scope", ["document", "record"])
@pytest.mark.parametrize("field", ["extra", "label", "allowed_labels", "review_coverage", "text"])
def test_extra_fields_are_not_silently_ignored(inputs, scope, field):
    dataset, sidecar, _, document = inputs
    target = document if scope == "document" else document["records"][0]
    target[field] = "synthetic-extra"
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("field,bad", [
    ("schema", "lurebench-label-evidence-v2"), ("schema", None), ("schema", True),
    ("schema", []), ("schema", {}), ("task", "provenance"), ("task", "Fraud"),
    ("task", None), ("task", 1), ("task", []), ("task", {}),
    ("policy", "majority-vote"), ("policy", None), ("policy", False),
    ("policy", []), ("policy", {}), ("records", None), ("records", True),
    ("records", 1), ("records", "records"), ("records", {}),
])
def test_document_discriminators_and_container_types_are_strict(inputs, field, bad):
    dataset, sidecar, _, document = inputs
    document[field] = bad
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("bad", [None, True, 1, "record", []])
def test_records_must_be_objects(inputs, bad):
    dataset, sidecar, _, document = inputs
    document["records"][0] = bad
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("bad", [None, True, 1, "unreviewed", {}, [], ["benign"],
                                  ["benign", "fraud", "uncertain"]])
def test_judgments_require_an_array_of_exactly_two_states(inputs, bad):
    dataset, sidecar, _, document = inputs
    document["records"][0]["judgments"] = bad
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("position", [0, 1])
@pytest.mark.parametrize("bad", [None, True, False, 0, 1, 1.0, [], {}, "", "Benign",
                                  "benign ", "unknown", "pending", "abstained"])
def test_judgment_states_are_not_coerced(inputs, position, bad):
    dataset, sidecar, _, document = inputs
    document["records"][0]["judgments"][position] = bad
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


BAD_NAMES = [None, True, 1, 1.0, [], {}, "", "   ", "line\nbreak", "nul\x00name",
             "del\x7fname", "surrogate\ud800", "x" * 257]
BAD_NAME_IDS = ["null", "boolean", "integer", "float", "array", "object", "empty",
                "blank", "newline", "nul", "delete", "surrogate", "too-long"]


@pytest.mark.parametrize("bad", BAD_NAMES, ids=BAD_NAME_IDS)
def test_invalid_evidence_ids_reject_against_an_otherwise_valid_dataset(inputs, bad):
    dataset, sidecar, _, document = inputs
    document["records"][0]["id"] = bad
    _write_evidence(sidecar, document)
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("field", ["reviewer-first", "reviewer-second", "rubric"])
@pytest.mark.parametrize("bad", BAD_NAMES, ids=BAD_NAME_IDS)
def test_invalid_review_identifiers_reject_in_preparation_and_loading(inputs, tmp_path, field, bad):
    dataset, sidecar, _, document = inputs
    if field == "rubric":
        document["rubric"] = bad
    else:
        document["reviewers"][0 if field == "reviewer-first" else 1] = bad
    before = _snapshot(dataset)
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=document["reviewers"],
                                         rubric=document["rubric"])
    assert not output.exists()
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert _snapshot(dataset) == before


@pytest.mark.parametrize("reviewers", [None, True, 2, "a,b", {}, [], ["a"],
                                        ["a", "b", "c"], ["same", "same"]])
def test_exactly_two_distinct_reviewers_required(inputs, tmp_path, reviewers):
    dataset, sidecar, _, document = inputs
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=reviewers, rubric=RUBRIC)
    assert not output.exists()
    document["reviewers"] = reviewers
    _write_evidence(sidecar, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


def test_preparation_requires_a_list_not_a_tuple_of_reviewers(inputs, tmp_path):
    dataset, _, _, _ = inputs
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=tuple(REVIEWERS), rubric=RUBRIC)
    assert not output.exists()


@pytest.mark.parametrize("bad", BAD_NAMES, ids=BAD_NAME_IDS)
def test_invalid_dataset_ids_reject_before_publication_and_loading(tmp_path, bad):
    cases = [_case(id=bad)]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    document = _document(dataset, cases)
    sidecar = _write_evidence(tmp_path / "evidence.json", document)
    output = tmp_path / "must-not-exist.json"
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert not output.exists()
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("codepoint", range(0x80, 0xA0), ids=lambda point: f"U+{point:04X}")
@pytest.mark.parametrize("field", ["id", "reviewer-first", "reviewer-second", "rubric"])
def test_every_c1_control_is_rejected_independently(tmp_path, codepoint, field):
    bad = f"synthetic-{chr(codepoint)}-name"
    cases = [_case(id=bad)] if field == "id" else [_case()]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    document = _document(dataset, cases)
    if field == "rubric":
        document["rubric"] = bad
    elif field.startswith("reviewer"):
        document["reviewers"][0 if field == "reviewer-first" else 1] = bad
    sidecar = _write_evidence(tmp_path / "evidence.json", document)
    output = tmp_path / "must-not-exist.json"
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=document["reviewers"],
                                         rubric=document["rubric"])
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert not output.exists()
    assert _snapshot(dataset, sidecar) == before


def test_256_character_unicode_ids_and_review_identifiers_are_accepted(tmp_path):
    cases = [_case(id="界" * 256)]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    output = tmp_path / "evidence.json"
    reviewers = ["é" * 256, "界" * 256]
    document = evidence.prepare_label_evidence(dataset, output, reviewers=reviewers, rubric="é" * 256)
    assert document["reviewers"] == reviewers
    assert document["records"][0]["id"] == "界" * 256
    assert evidence.load_label_evidence(dataset, output)["document"] == document


@pytest.mark.parametrize("raw", [b"", b" ", b"[]", b"null", b"true", b"1", b'"document"',
                                  b"{", b"{} {}", b"// comment\n{}", b'{"x":1,}',
                                  b"\xff", b"\xc0\xaf", b"\xed\xa0\x80"],
                         ids=["empty", "whitespace", "array", "null", "boolean", "number",
                              "string", "truncated", "two-documents", "comment", "trailing-comma",
                              "invalid-utf8", "overlong-utf8", "encoded-surrogate"])
def test_malformed_evidence_is_rejected_read_only(inputs, raw):
    dataset, sidecar, _, _ = inputs
    sidecar.write_bytes(raw)
    before = _snapshot(dataset, sidecar)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("field", ["schema", "dataset_sha256", "id", "text_sha256", "judgments"])
def test_duplicate_json_keys_reject_even_when_values_are_identical(inputs, field):
    dataset, sidecar, _, document = inputs
    value = document[field] if field in document else document["records"][0][field]
    member = json.dumps(field) + ":" + json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    raw = _canonical(document)
    assert member.encode("utf-8") in raw
    sidecar.write_bytes(raw.replace(member.encode("utf-8"), (member + "," + member).encode("utf-8"), 1))
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("token", [b"NaN", b"Infinity", b"-Infinity", b"1e999", b'"\\ud800"'])
def test_nonfinite_values_and_escaped_surrogates_reject(inputs, token):
    dataset, sidecar, _, document = inputs
    raw = _canonical(document)
    sidecar.write_bytes(raw.replace(b'"unreviewed"', token, 1))
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_json_auto_detection_must_not_admit_non_utf8(inputs, encoding):
    dataset, sidecar, _, document = inputs
    sidecar.write_bytes(json.dumps(document).encode(encoding))
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


@pytest.mark.parametrize("invalid", [b"\xff", b"\xc0\xaf", b"\xed\xa0\x80"])
def test_invalid_utf8_inside_an_otherwise_valid_document_is_not_repaired(inputs, invalid):
    dataset, sidecar, _, document = inputs
    raw = _canonical(document)
    # Ignoring, replacing, or Latin-1-decoding these bytes would leave a usable
    # reviewer name, so a schema-only check cannot stand in for strict UTF-8.
    sidecar.write_bytes(raw.replace(REVIEWERS[0].encode(), b"synthetic-" + invalid + b"-reviewer", 1))
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


def test_evidence_byte_ceiling_is_exact_and_inclusive(inputs):
    dataset, sidecar, _, document = inputs
    assert type(evidence.MAX_EVIDENCE_BYTES) is int
    assert evidence.MAX_EVIDENCE_BYTES == 16 * 1024 * 1024
    raw = _canonical(document)
    sidecar.write_bytes(raw + b" " * (16 * 1024 * 1024 - len(raw)))
    assert evidence.load_label_evidence(dataset, sidecar)["document"] == document
    with sidecar.open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)


def test_prepared_output_limit_is_checked_before_publication(inputs, tmp_path, monkeypatch):
    dataset, _, _, document = inputs
    length = len(_canonical(document))
    monkeypatch.setattr(evidence, "MAX_EVIDENCE_BYTES", length)
    accepted = tmp_path / "at-limit.json"
    assert evidence.prepare_label_evidence(dataset, accepted, reviewers=REVIEWERS, rubric=RUBRIC) == document
    assert accepted.stat().st_size == length
    monkeypatch.setattr(evidence, "MAX_EVIDENCE_BYTES", length - 1)
    rejected = tmp_path / "too-large.json"
    before = set(tmp_path.iterdir())
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, rejected, reviewers=REVIEWERS, rubric=RUBRIC)
    assert set(tmp_path.iterdir()) == before
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, accepted)


def test_dataset_byte_ceiling_is_64_mib_not_the_generic_loader_limit(tmp_path):
    dataset = _write_dataset(tmp_path / "dataset.jsonl", [_case()])
    remaining = 64 * 1024 * 1024 - dataset.stat().st_size
    # Valid JSONL comments keep individual lines below the separate record limit.
    with dataset.open("ab") as stream:
        while remaining:
            count = min(remaining, 1024 * 1024)
            stream.write(b"//" + b" " * (count - 3) + b"\n" if count >= 3 else b"\n" * count)
            remaining -= count
    output = tmp_path / "at-limit.json"
    document = evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    assert dataset.stat().st_size == 64 * 1024 * 1024
    assert document["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    assert evidence.load_label_evidence(dataset, output)["document"] == document
    with dataset.open("ab") as stream:
        stream.write(b"\n")
    # Rebind the digest so the load cannot pass this test by rejecting a stale hash.
    document["dataset_sha256"] = hashlib.sha256(dataset.read_bytes()).hexdigest()
    _write_evidence(output, document)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, output)
    rejected = tmp_path / "over-limit.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, rejected, reviewers=REVIEWERS, rubric=RUBRIC)
    assert not rejected.exists()


def test_ten_thousand_cases_are_allowed_but_one_more_is_rejected(tmp_path):
    cases = [_case(index) for index in range(10_000)]
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    output = tmp_path / "at-limit.json"
    document = evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    assert len(document["records"]) == 10_000
    assert evidence.load_label_evidence(dataset, output)["review_coverage"]["records"] == 10_000
    cases.append(_case(10_000))
    _write_dataset(dataset, cases)
    _write_evidence(output, _document(dataset, cases))
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, output)
    rejected = tmp_path / "over-limit.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, rejected, reviewers=REVIEWERS, rubric=RUBRIC)
    assert not rejected.exists()


@pytest.mark.parametrize("kind", ["empty", "duplicate-id", "boolean-label", "float-label", "bad-utf8", "duplicate-key"])
def test_invalid_dataset_rejects_without_publishing(tmp_path, kind):
    cases = [_case(), _case(1)]
    if kind == "empty":
        cases = []
    elif kind == "duplicate-id":
        cases[1]["id"] = cases[0]["id"]
    elif kind == "boolean-label":
        cases[1]["label"] = True
    elif kind == "float-label":
        cases[1]["label"] = 1.0
    dataset = _write_dataset(tmp_path / "dataset.jsonl", cases)
    if kind == "bad-utf8":
        dataset.write_bytes(b"\xff")
    elif kind == "duplicate-key":
        dataset.write_bytes(dataset.read_bytes().replace(b'"label": 0', b'"label": 0, "label": 0', 1))
    sidecar = _write_evidence(tmp_path / "evidence.json", _document(dataset, cases))
    before = _snapshot(dataset, sidecar)
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    with pytest.raises(ValueError):
        evidence.load_label_evidence(dataset, sidecar)
    assert not output.exists()
    assert _snapshot(dataset, sidecar) == before


def test_existing_output_and_dataset_are_never_overwritten(inputs, tmp_path):
    dataset, sidecar, _, _ = inputs
    for output in (dataset, sidecar):
        before = _snapshot(dataset, sidecar)
        entries = set(tmp_path.iterdir())
        with pytest.raises((FileExistsError, ValueError)):
            evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
        assert _snapshot(dataset, sidecar) == before
        assert set(tmp_path.iterdir()) == entries


@pytest.mark.skipif(os.name != "posix", reason="POSIX private file permissions")
def test_publication_is_private_even_with_permissive_umask(inputs, tmp_path):
    dataset, _, _, _ = inputs
    output = tmp_path / "private.json"
    previous = os.umask(0)
    try:
        evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    finally:
        os.umask(previous)
    assert stat.S_ISREG(output.stat().st_mode)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    before = _snapshot(dataset, output)
    evidence.load_label_evidence(dataset, output)
    assert _snapshot(dataset, output) == before


def _symlink(link, target, *, directory=False):
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {type(exc).__name__}")


@pytest.mark.parametrize("which", ["dataset", "evidence"])
@pytest.mark.parametrize("kind", ["symlink", "dangling-symlink", "directory", "symlink-parent"])
def test_only_regular_nonsymlink_input_files_are_admitted(inputs, tmp_path, which, kind):
    dataset, sidecar, _, _ = inputs
    original = dataset if which == "dataset" else sidecar
    source = tmp_path / "nonregular-input"
    before = _snapshot(dataset, sidecar)
    if kind == "symlink":
        _symlink(source, original)
    elif kind == "dangling-symlink":
        _symlink(source, tmp_path / "missing-target")
    elif kind == "directory":
        source.mkdir()
    else:
        _symlink(source, tmp_path, directory=True)
        source = source / original.name
    candidate_dataset = source if which == "dataset" else dataset
    candidate_sidecar = source if which == "evidence" else sidecar
    with pytest.raises((ValueError, OSError)):
        evidence.load_label_evidence(candidate_dataset, candidate_sidecar)
    if which == "dataset":
        output = tmp_path / "must-not-exist.json"
        with pytest.raises((ValueError, OSError)):
            evidence.prepare_label_evidence(source, output, reviewers=REVIEWERS, rubric=RUBRIC)
        assert not output.exists()
    assert _snapshot(dataset, sidecar) == before


@pytest.mark.parametrize("kind", ["symlink", "dangling-symlink", "directory", "symlink-parent"])
def test_nonregular_destinations_are_not_followed_or_replaced(inputs, tmp_path, kind):
    dataset, sidecar, _, _ = inputs
    output = tmp_path / "destination"
    absent = tmp_path / "must-stay-absent"
    if kind == "symlink":
        _symlink(output, sidecar)
    elif kind == "dangling-symlink":
        _symlink(output, absent)
    elif kind == "directory":
        output.mkdir()
    else:
        _symlink(output, tmp_path, directory=True)
        output = output / "must-stay-absent"
    before = _snapshot(dataset, sidecar)
    entries = set(tmp_path.iterdir())
    with pytest.raises((ValueError, OSError)):
        evidence.prepare_label_evidence(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC)
    assert _snapshot(dataset, sidecar) == before
    assert set(tmp_path.iterdir()) == entries
    assert not absent.exists()
    if kind in {"symlink", "dangling-symlink"}:
        assert output.is_symlink()
    elif kind == "directory":
        assert output.is_dir()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO support")
@pytest.mark.parametrize("operation", ["prepare-dataset", "load-dataset", "load-evidence", "prepare-output"])
def test_fifo_is_rejected_without_blocking_or_replacement(inputs, tmp_path, operation):
    dataset, sidecar, _, _ = inputs
    fifo = tmp_path / "synthetic.fifo"
    os.mkfifo(fifo)
    output = tmp_path / "must-not-exist.json"
    before = _snapshot(dataset, sidecar)
    # Isolate potential blocking regressions, so even an unsafe reader fails the
    # test in bounded time instead of hanging the parent's focused test run.
    script = """
import sys
from pathlib import Path
from lurebench.label_evidence import prepare_label_evidence, load_label_evidence
operation, dataset, sidecar, fifo, output = sys.argv[1:]
dataset, sidecar, fifo, output = map(Path, (dataset, sidecar, fifo, output))
try:
    if operation == "prepare-dataset":
        prepare_label_evidence(fifo, output, reviewers=["a", "b"], rubric="synthetic")
    elif operation == "prepare-output":
        prepare_label_evidence(dataset, fifo, reviewers=["a", "b"], rubric="synthetic")
    elif operation == "load-dataset":
        load_label_evidence(fifo, sidecar)
    else:
        load_label_evidence(dataset, fifo)
except (ValueError, OSError):
    sys.exit(0)
sys.exit(1)
"""
    completed = subprocess.run(
        [sys.executable, "-c", script, operation, str(dataset), str(sidecar), str(fifo), str(output)],
        capture_output=True, text=True, timeout=5, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert stat.S_ISFIFO(fifo.lstat().st_mode)
    assert not output.exists()
    assert _snapshot(dataset, sidecar) == before
