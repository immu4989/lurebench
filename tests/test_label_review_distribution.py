"""Offline checks for exported manifests and their wheel/source distribution inputs."""

import hashlib
import importlib.util
import json
import shutil
import tomllib
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry

from lurebench import label_review
from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_rates import write_label_rates
from lurebench.label_sensitivity import write_label_sensitivity
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = "spec/label-review-bundle-v1.schema.json"
FILE_LIMITS = {
    "dataset.jsonl": 64 * 1024 * 1024,
    "baseline-plan.json": 64 * 1024,
    "baseline-outcomes.json": 16 * 1024 * 1024,
    "candidate-plan.json": 64 * 1024,
    "candidate-outcomes.json": 16 * 1024 * 1024,
    "evidence.json": 16 * 1024 * 1024,
    "report.json": 16 * 1024 * 1024,
}


@pytest.fixture(scope="module")
def validator():
    schema = json.loads((ROOT / SCHEMA_PATH).read_bytes())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)
    # An empty registry gives the standalone schema no external retrieval mechanism.
    return Draft202012Validator(schema, registry=Registry())


@pytest.fixture(scope="module", params=["sensitivity", "rates"])
def exported(request, tmp_path_factory):
    kind = request.param
    root = tmp_path_factory.mktemp(kind)
    dataset = root / "synthetic.jsonl"
    save_jsonl([
        Lure("a", "Synthetic first case", 0, "human", "benign"),
        Lure("b", "Synthetic second case", 1, "human", "phishing"),
    ], dataset)
    sources = [dataset]
    for system in ("baseline", "candidate"):
        study = root / system
        prepare_trials(dataset, study, task="fraud", name=system, context="synthetic",
                       trials=2, threshold=0.5)
        sources.extend((study / "plan.json", study / "outcomes.json"))
    evidence = root / "judgments.json"
    prepare_label_evidence(dataset, evidence, reviewers=["synthetic-a", "synthetic-b"],
                           rubric="synthetic-rubric")
    sources.append(evidence)
    report = root / "retained.json"
    write = write_label_rates if kind == "rates" else write_label_sensitivity
    write(*sources, report)
    bundle = root / "bundle"
    label_review.export_label_review(*sources, report, bundle, kind=kind,
                                     include_private_source=True)
    return kind, bundle, (*sources, report)


@pytest.fixture
def manifest(exported):
    return json.loads((exported[1] / "manifest.json").read_bytes())


def test_generated_manifest_binds_only_the_seven_original_inputs(validator, exported, manifest):
    kind, bundle, inputs = exported
    validator.validate(manifest)
    files = {}
    for name, source in zip(FILE_LIMITS, inputs, strict=True):
        raw = source.read_bytes()
        files[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    expected = {
        "schema": "lurebench-label-review-bundle-v1", "kind": kind,
        "contains_private_source": True, "files": files,
        "limitations": list(label_review.LIMITATIONS),
    }
    raw = (bundle / "manifest.json").read_bytes()
    assert raw == _json_bytes(expected)
    assert len(raw) <= 16 * 1024


def test_manifest_is_closed_and_all_fields_are_required(validator, manifest):
    for key in manifest:
        changed = manifest.copy()
        del changed[key]
        assert not validator.is_valid(changed), key
    for changed in (None, [], {**manifest, "profile": "operational-group-comparison-v1"}):
        assert not validator.is_valid(changed)
    files = manifest["files"]
    for value in (None, [], {**files, "manifest.json": files["report.json"]}):
        assert not validator.is_valid({**manifest, "files": value})


@pytest.mark.parametrize("field,value", [
    ("schema", "lurebench-trial-review-bundle-v1"), ("schema", "lurebench-label-review-bundle-v2"),
    ("kind", "Rates"), ("kind", "auto"), ("kind", None), ("kind", ["sensitivity"]),
    ("contains_private_source", False), ("contains_private_source", 1),
    ("contains_private_source", "true"),
])
def test_identifiers_and_privacy_marker_are_exact(validator, manifest, field, value):
    assert not validator.is_valid({**manifest, field: value})


def test_limitations_are_the_exact_ordered_list(validator, manifest):
    items = list(label_review.LIMITATIONS)
    assert validator.schema["properties"]["limitations"]["const"] == items
    for changed in (None, [], items[:-1], items[::-1], items + ["extra"], ["other", *items[1:]]):
        assert not validator.is_valid({**manifest, "limitations": changed})


@pytest.mark.parametrize("name", FILE_LIMITS)
def test_each_file_and_its_exact_fields_are_required(validator, manifest, name):
    files = manifest["files"]
    entry = files.pop(name)
    assert not validator.is_valid(manifest)
    for changed in (None, [], {"bytes": entry["bytes"]}, {"sha256": entry["sha256"]},
                    {**entry, "path": "original.json"}):
        files[name] = changed
        assert not validator.is_valid(manifest), changed


@pytest.mark.parametrize("name,limit", FILE_LIMITS.items())
def test_byte_counts_have_individual_inclusive_limits(validator, manifest, name, limit):
    entry = manifest["files"][name]
    for value in (1, limit):
        entry["bytes"] = value
        validator.validate(manifest)
    for value in (-1, 0, limit + 1, True, 1.5, "1", None):
        entry["bytes"] = value
        assert not validator.is_valid(manifest), value


@pytest.mark.parametrize("name", FILE_LIMITS)
def test_digests_are_exactly_64_lowercase_hex_characters(validator, manifest, name):
    entry = manifest["files"][name]
    entry["sha256"] = "0123456789abcdef" * 4
    validator.validate(manifest)
    # A regex ending in $ alone can match before a final newline.
    for value in ("a" * 63, "a" * 65, "A" * 64, "g" * 64, "a" * 64 + "\n", 0, None, []):
        entry["sha256"] = value
        assert not validator.is_valid(manifest), value


@pytest.mark.parametrize("field", ["sha256", "bytes"])
def test_structural_validation_is_not_exact_replay(validator, exported, manifest, tmp_path, field):
    kind, bundle, _ = exported
    entry = manifest["files"]["report.json"]
    # JSON Schema treats integral floats as integers; canonical replay checks the token.
    entry[field] = "0" * 64 if field == "sha256" else float(entry["bytes"])
    validator.validate(manifest)
    copy = shutil.copytree(bundle, tmp_path / "changed")
    (copy / "manifest.json").write_bytes(_json_bytes(manifest))
    result = label_review.verify_label_review(copy, kind=kind)
    assert result["report_matches"] is True
    assert result["manifest_matches"] is False
    assert result["matches_replay"] is False


def test_wheel_force_includes_schema_once_without_runtime_dependencies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    includes = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert includes[SCHEMA_PATH] == f"lurebench/{SCHEMA_PATH}"
    assert list(includes.values()).count(includes[SCHEMA_PATH]) == 1
    assert project["project"]["dependencies"] == []


def test_source_reproduction_inventory_includes_bundle_inputs():
    spec = importlib.util.spec_from_file_location(
        "label_review_source_distribution", ROOT / "scripts/check_source_distribution.py",
    )
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    sources = checker.required_sources(ROOT, "lurebench")
    for path in (SCHEMA_PATH, "lurebench/label_review.py", "docs/LABEL_REVIEW_BUNDLE_CONTRACT.md",
                 "tests/test_label_review_distribution.py"):
        assert sources[path] == ROOT / path
        assert sources[path].read_bytes(), path
