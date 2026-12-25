"""Offline structural checks for the two private reviewer-facing documents."""

import hashlib
import json
import tomllib
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry

from lurebench.label_assignments import prepare_label_assignments
from lurebench.schema import Lure, save_jsonl

ROOT = Path(__file__).resolve().parents[1]
KINDS = ("assignment", "response")


def _canonical(document):
    return json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8") + b"\n"


@pytest.fixture(scope="module")
def validators():
    result = {}
    for kind in KINDS:
        path = ROOT / f"spec/label-{kind}-v1.schema.json"
        schema = json.loads(path.read_bytes())
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        Draft202012Validator.check_schema(schema)
        result[kind] = Draft202012Validator(schema, registry=Registry())
    return result


@pytest.fixture
def assignment():
    return {
        "schema": "lurebench-label-assignment-v1",
        "task": "fraud",
        "rubric": "guide-v1",
        "records": [{"token": "0123456789abcdef" * 2, "text": "The library opens at nine."}],
    }


@pytest.fixture
def response():
    return {
        "schema": "lurebench-label-response-v1",
        "assignment_sha256": "0123456789abcdef" * 4,
        "records": [{"token": "0123456789abcdef" * 2, "judgment": "unreviewed"}],
    }


def test_schemas_are_included_in_wheel():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    includes = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    for kind in KINDS:
        path = f"spec/label-{kind}-v1.schema.json"
        assert includes[path] == f"lurebench/{path}"
        assert list(includes.values()).count(includes[path]) == 1


def test_both_emitted_assignments_and_blank_responses(validators, tmp_path):
    texts = ["  Café hours:\nNine to five.  ", "The library is open.", "The library is open."]
    dataset = tmp_path / "synthetic.jsonl"
    rows = [Lure(f"case-{i}", text, 0, "ai", "benign") for i, text in enumerate(texts)]
    save_jsonl(rows, dataset)
    packets = tmp_path / "packets"
    summary = prepare_label_assignments(
        dataset, packets, reviewers=["synthetic-a", "synthetic-b"], rubric="guide-v1",
        include_private_source=True,
    )
    seen = set()
    for slot in ("first", "second"):
        raw = (packets / f"{slot}.json").read_bytes()
        blank_raw = (packets / f"{slot}-response.json").read_bytes()
        packet = json.loads(raw)
        blank = json.loads(blank_raw)
        assert raw == _canonical(packet)
        assert blank_raw == _canonical(blank)
        validators["assignment"].validate(packet)
        validators["response"].validate(blank)
        assert packet["rubric"] == "guide-v1"
        assert sorted(row["text"] for row in packet["records"]) == sorted(texts)
        tokens = {row["token"] for row in packet["records"]}
        assert len(tokens) == len(texts)
        assert seen.isdisjoint(tokens)
        seen.update(tokens)
        digest = hashlib.sha256(raw).hexdigest()
        assert blank["assignment_sha256"] == summary[f"{slot}_sha256"] == digest
        assert sorted(row["token"] for row in blank["records"]) == sorted(tokens)
        assert all(row["judgment"] == "unreviewed" for row in blank["records"])


@pytest.mark.parametrize("kind", KINDS)
def test_closed_objects_and_record_bounds(validators, assignment, response, kind):
    validator = validators[kind]
    doc = assignment if kind == "assignment" else response
    row = doc["records"][0]
    validator.validate(doc)
    properties = validator.schema["properties"]
    assert set(properties) == set(doc)
    assert set(properties["records"]["items"]["properties"]) == set(row)
    assert not validator.is_valid([])
    assert not validator.is_valid({**doc, "schema": "other"})
    for field in doc:
        assert not validator.is_valid({k: v for k, v in doc.items() if k != field})
    for field in row:
        partial = {k: v for k, v in row.items() if k != field}
        assert not validator.is_valid({**doc, "records": [partial]})
    for extra in ("reviewer", "id", "label", "metadata", "score", "judgments"):
        assert not validator.is_valid({**doc, extra: None})
        assert not validator.is_valid({**doc, "records": [{**row, extra: None}]})
    for records in (None, {}, [], [None], [row, row]):
        assert not validator.is_valid({**doc, "records": records})
    # Check the upper bound without a quadratic uniqueItems scan of 10,000 objects.
    assert properties["records"]["maxItems"] == 10000


def test_tokens_and_assignment_digest_are_exact_lowercase_hex(validators, assignment, response):
    for kind, doc, target, field, size in (
        ("assignment", assignment, assignment["records"][0], "token", 32),
        ("response", response, response["records"][0], "token", 32),
        ("response", response, response, "assignment_sha256", 64),
    ):
        validator = validators[kind]
        validator.validate(doc)
        value = target[field]
        for bad in (None, 1, value[:-1], value + "a", value + "\n", "A" * size, "g" * size):
            target[field] = bad
            assert not validator.is_valid(doc), (kind, field, bad)
        target[field] = value


def test_task_and_rubric_identifier(validators, assignment):
    validator = validators["assignment"]
    assert not validator.is_valid({**assignment, "task": "provenance"})
    validator.validate({**assignment, "rubric": "é" * 256})
    for bad in (None, 0, "", " \u2003", "a" * 257):
        assert not validator.is_valid({**assignment, "rubric": bad})
    for code in (*range(32), *range(127, 160), 0xD800, 0xDFFF):
        assert not validator.is_valid({**assignment, "rubric": f"a{chr(code)}b"}), code


def test_text_is_nonblank_unicode_but_schema_length_counts_characters(validators, assignment):
    validator = validators["assignment"]
    row = assignment["records"][0]
    for bad in (None, 0, "", " \n\t\u2003", "a\ud800", "\udfffb", "a" * 65537):
        row["text"] = bad
        assert not validator.is_valid(assignment)
    row["text"] = "a" * 65536
    validator.validate(assignment)
    # Only the runtime can enforce the UTF-8 byte limit on decoded text.
    row["text"] = "é" * 32769
    assert len(row["text"].encode("utf-8")) > 65536
    validator.validate(assignment)


def test_response_judgments(validators, response):
    validator = validators["response"]
    for judgment in ("benign", "fraud", "uncertain", "unreviewed"):
        response["records"][0]["judgment"] = judgment
        validator.validate(response)
    for bad in ("Benign", "pending", "", None, False, 1, ["benign"]):
        response["records"][0]["judgment"] = bad
        assert not validator.is_valid(response)


def test_structure_cannot_verify_a_pin_or_token_coverage(validators, assignment, response):
    # A well-formed digest need not bind this assignment, and distinct rows
    # can repeat a token. Separate tokens cannot anonymize the source text.
    assert response["assignment_sha256"] != hashlib.sha256(_canonical(assignment)).hexdigest()
    validators["response"].validate(response)
    assignment["records"].append({**assignment["records"][0], "text": "The café is open."})
    response["records"].append({**response["records"][0], "judgment": "benign"})
    validators["assignment"].validate(assignment)
    validators["response"].validate(response)
