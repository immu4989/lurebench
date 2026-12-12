"""Frozen structural and distribution contracts, not source replay or a math oracle."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tomllib
from copy import deepcopy
from email.parser import Parser
from itertools import product
from pathlib import Path
from zipfile import ZipFile

import pytest
from jsonschema import Draft202012Validator

from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_sensitivity import compare_label_sensitivity, verify_label_sensitivity
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_INPUTS = (
    "spec/label-evidence-v1.schema.json",
    "spec/label-sensitivity-v1.schema.json",
)
MODULE_INPUTS = (
    "lurebench/label_evidence.py",
    "lurebench/label_sensitivity_math.py",
    "lurebench/label_sensitivity.py",
)
SOURCE_INPUTS = (*MODULE_INPUTS, *SCHEMA_INPUTS,
                 "docs/LABEL_SENSITIVITY_CONTRACT.md",
                 "tests/test_label_sensitivity_distribution.py")
STATES = ("benign", "fraud", "uncertain", "unreviewed")
PAIRS = tuple(f"{first}/{second}" for first, second in product(STATES, repeat=2))
COUNTS = ("positive", "negative", "abstained", "error", "pending")
SOURCES = (
    "dataset_sha256", "baseline_plan_sha256", "baseline_outcomes_sha256",
    "candidate_plan_sha256", "candidate_outcomes_sha256", "evidence_sha256",
)
LIMITATIONS = [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
]

# Specify the exact contract independently of the producer and schema. The first
# case exercises the same nested shape as every other case in the report.
OBJECT_FIELDS = {
    (): ("schema", "task", "reference_policy", "sources", "review_coverage",
         "analysis", "limitations"),
    ("sources",): SOURCES,
    ("review_coverage",): ("records", "agreed_benign", "agreed_fraud", "disagreed",
                           "uncertain", "unreviewed", "pairs"),
    ("review_coverage", "pairs"): PAIRS,
    ("analysis",): ("schema", "records", "trials_per_record", "total_observations_per_system",
                    "outcomes", "original", "observed", "completion", "cases"),
    ("analysis", "outcomes"): ("baseline", "candidate"),
    ("analysis", "cases", 0): ("id", "original_label", "allowed_labels", "baseline",
                               "candidate", "original", "observed", "completion"),
}
for _system in ("baseline", "candidate"):
    OBJECT_FIELDS["analysis", "outcomes", _system] = COUNTS
    OBJECT_FIELDS["analysis", "cases", 0, _system] = COUNTS
for _prefix in (("analysis",), ("analysis", "cases", 0)):
    for _kind in ("original", "observed", "completion"):
        OBJECT_FIELDS[*_prefix, _kind] = ("correct", "wrong")
        if _kind != "original":
            for _metric in ("correct", "wrong"):
                OBJECT_FIELDS[*_prefix, _kind, _metric] = ("lower", "upper", "direction")


def _at(document, path):
    for key in path:
        document = document[key]
    return document


def _replaced(document, path, value):
    changed = deepcopy(document)
    _at(changed, path[:-1])[path[-1]] = value
    return changed


@pytest.fixture(scope="module")
def validator():
    schema = json.loads((ROOT / SCHEMA_INPUTS[1]).read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    """Exercise the real offline producer with all review pairs and all outcomes."""
    root = tmp_path_factory.mktemp("label-sensitivity-schema")
    dataset = root / "synthetic.jsonl"
    save_jsonl([
        Lure(f"case-{index}", f"Synthetic review example {index}", index % 2,
             "human", "phishing" if index % 2 else "benign")
        for index in range(16)
    ], dataset)
    sources = [dataset]
    for system in ("baseline", "candidate"):
        study = root / system
        prepare_trials(dataset, study, task="fraud", name=system, context="synthetic",
                       trials=5, threshold=0.5)
        outcomes = study / "outcomes.json"
        document = json.loads(outcomes.read_bytes())
        for row in document["outcomes"]:
            value = (0.1, 0.9, "abstained", "error", "pending")[row["trial"] - 1]
            row.update(status="scored" if isinstance(value, float) else value,
                       score=value if isinstance(value, float) else None,
                       error_code="timeout" if value == "error" else None)
        outcomes.write_bytes(_json_bytes(document))
        sources.extend((study / "plan.json", outcomes))
    evidence = root / "evidence.json"
    document = prepare_label_evidence(dataset, evidence,
                                      reviewers=["synthetic-a", "synthetic-b"],
                                      rubric="synthetic-rubric-v1")
    for row, pair in zip(document["records"], product(STATES, repeat=2), strict=True):
        row["judgments"] = list(pair)
    evidence.write_bytes(_json_bytes(document))
    sources.append(evidence)
    return compare_label_sensitivity(*sources), document, tuple(sources)


def test_both_schemas_admit_generated_documents(validator, generated):
    report, evidence, _ = generated
    validator.validate(report)
    evidence_schema = json.loads((ROOT / SCHEMA_INPUTS[0]).read_bytes())
    Draft202012Validator.check_schema(evidence_schema)
    Draft202012Validator(evidence_schema).validate(evidence)
    assert report["limitations"] == LIMITATIONS
    assert report["review_coverage"]["pairs"] == dict.fromkeys(PAIRS, 1)
    assert {tuple(case["allowed_labels"]) for case in report["analysis"]["cases"]} == {
        (0,), (1,), (0, 1),
    }
    for path, fields in OBJECT_FIELDS.items():
        assert set(_at(report, path)) == set(fields), path


@pytest.mark.parametrize("codepoint", range(0x80, 0xA0), ids=lambda value: f"U+{value:04X}")
@pytest.mark.parametrize("path", [
    ("records", 0, "id"), ("reviewers", 0), ("reviewers", 1), ("rubric",),
], ids=["id", "first-reviewer", "second-reviewer", "rubric"])
def test_evidence_schema_rejects_every_c1_control_in_bounded_names(codepoint, path):
    # Hand-built evidence keeps this schema regression independent of producer
    # preparation and loader rejection. Surrounding text prevents a blank-name
    # check from accidentally masking a missing control-character restriction.
    schema = json.loads((ROOT / SCHEMA_INPUTS[0]).read_bytes())
    evidence_validator = Draft202012Validator(schema)
    evidence = {
        "schema": "lurebench-label-evidence-v1", "task": "fraud",
        "policy": "two-reviewer-agreement-v1", "dataset_sha256": "a" * 64,
        "reviewers": ["reviewer-a", "reviewer-b"], "rubric": "rubric-v1",
        "records": [{"id": "case-1", "text_sha256": "b" * 64,
                     "judgments": ["unreviewed", "unreviewed"]}],
    }
    evidence_validator.validate(evidence)
    changed = _replaced(evidence, path, f"prefix{chr(codepoint)}suffix")
    errors = list(evidence_validator.iter_errors(changed))
    assert len(errors) == 1
    assert tuple(errors[0].absolute_path) == path
    assert errors[0].validator == "not"


@pytest.mark.parametrize("path", OBJECT_FIELDS)
def test_every_object_rejects_unknown_fields(validator, generated, path):
    report = deepcopy(generated[0])
    _at(report, path)["unexpected"] = 0
    assert not validator.is_valid(report), path


@pytest.mark.parametrize("path,field", [
    (path, field) for path, fields in OBJECT_FIELDS.items() for field in fields
])
def test_every_field_is_required(validator, generated, path, field):
    report = deepcopy(generated[0])
    del _at(report, path)[field]
    assert not validator.is_valid(report), (*path, field)


@pytest.mark.parametrize("path", OBJECT_FIELDS)
@pytest.mark.parametrize("value", [None, [], "object", 0, True])
def test_nested_objects_cannot_be_replaced_with_other_types(validator, generated, path, value):
    report = _replaced(generated[0], path, value) if path else value
    assert not validator.is_valid(report)


@pytest.mark.parametrize("path,value", [
    (("schema",), "lurebench-label-sensitivity-v2"),
    (("task",), "provenance"),
    (("reference_policy",), "majority-v1"),
    (("analysis", "schema"), "lurebench-label-sensitivity-analysis-v2"),
    (("analysis", "cases", 0, "original_label"), 2),
    (("analysis", "cases", 0, "original_label"), True),
])
def test_only_frozen_versions_task_policy_and_labels_are_admitted(
        validator, generated, path, value):
    assert not validator.is_valid(_replaced(generated[0], path, value))


@pytest.mark.parametrize("labels", [[], [1, 0], [0, 0], [1, 1], [0, 1, 0], [2], [-1],
                                    [True], [False], ["0"], [0.5], None, 0])
def test_allowed_references_are_exact_ordered_binary_arrays(validator, generated, labels):
    assert not validator.is_valid(_replaced(
        generated[0], ("analysis", "cases", 0, "allowed_labels"), labels,
    ))


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("digest", ["", "a" * 63, "a" * 65, "A" * 64, "g" * 64,
                                    "a" * 64 + "\n", None, 1])
def test_every_source_requires_a_lowercase_sha256(validator, generated, source, digest):
    assert not validator.is_valid(_replaced(generated[0], ("sources", source), digest))


@pytest.mark.parametrize("identifier", ["", " ", "\u00a0", "x" * 257, "x\x00", "x\n",
                                        "x\x1f", "x\x7f", "x\x80", "x\x9f",
                                        "x\ud800", "x\udfff", None, 1])
def test_case_identifiers_are_bounded_nonblank_and_control_free(validator, generated, identifier):
    assert not validator.is_valid(_replaced(
        generated[0], ("analysis", "cases", 0, "id"), identifier,
    ))


@pytest.mark.parametrize("identifier", ["x", "x" * 256, "Case café 😀", " padded ID "])
def test_valid_unicode_and_boundary_identifiers_are_admitted(validator, generated, identifier):
    validator.validate(_replaced(generated[0], ("analysis", "cases", 0, "id"), identifier))


# Scalar limits apply even when the surrounding document is arithmetically
# inconsistent. Reconciliation is deliberately not promised by JSON Schema.
NUMERIC_LIMITS = [
    (("analysis", "records"), 1, 10000),
    (("review_coverage", "records"), 1, 10000),
    (("analysis", "trials_per_record"), 1, 100),
    (("analysis", "total_observations_per_system"), 1, 50000),
    (("analysis", "cases", 0, "original_label"), 0, 1),
]
NUMERIC_LIMITS.extend(
    (("review_coverage", field), 0, 10000)
    for field in ("agreed_benign", "agreed_fraud", "disagreed", "uncertain", "unreviewed")
)
NUMERIC_LIMITS.extend((("review_coverage", "pairs", pair), 0, 10000) for pair in PAIRS)
for _system, _count in product(("baseline", "candidate"), COUNTS):
    NUMERIC_LIMITS.append((("analysis", "outcomes", _system, _count), 0, 50000))
    NUMERIC_LIMITS.append((("analysis", "cases", 0, _system, _count), 0, 100))
for _prefix, _maximum in ((("analysis",), 50000), (("analysis", "cases", 0), 100)):
    for _metric in ("correct", "wrong"):
        NUMERIC_LIMITS.append(((*_prefix, "original", _metric), -_maximum, _maximum))
        for _kind, _endpoint in product(("observed", "completion"), ("lower", "upper")):
            NUMERIC_LIMITS.append(((*_prefix, _kind, _metric, _endpoint), -_maximum, _maximum))


@pytest.mark.parametrize("path,lower,upper", NUMERIC_LIMITS)
def test_all_integer_fields_enforce_type_and_inclusive_limits(
        validator, generated, path, lower, upper):
    for value in (lower, upper):
        validator.validate(_replaced(generated[0], path, value))
    for value in (lower - 1, upper + 1, True, False, 0.5, "1", None):
        assert not validator.is_valid(_replaced(generated[0], path, value)), (path, value)


@pytest.mark.parametrize("prefix", [("analysis",), ("analysis", "cases", 0)])
@pytest.mark.parametrize("kind,metric", list(product(("observed", "completion"), ("correct", "wrong"))))
def test_directions_use_only_the_four_frozen_states(validator, generated, prefix, kind, metric):
    path = (*prefix, kind, metric, "direction")
    for direction in ("increased", "decreased", "unchanged", "unresolved"):
        validator.validate(_replaced(generated[0], path, direction))
    for direction in ("improved", "winner", "", 0, None):
        assert not validator.is_valid(_replaced(generated[0], path, direction))


def test_case_array_is_required_nonempty_and_capped(validator, generated):
    case_array = validator.schema["$defs"]["analysis"]["properties"]["cases"]
    assert case_array["minItems"] == 1
    assert case_array["maxItems"] == 10000
    for cases in ([], {}, None):
        assert not validator.is_valid(_replaced(generated[0], ("analysis", "cases"), cases))
    # Check cardinality without walking ten thousand otherwise-valid case objects.
    cardinality = Draft202012Validator({key: case_array[key]
                                       for key in ("type", "minItems", "maxItems")})
    cardinality.validate([None] * 10000)
    assert not cardinality.is_valid([None] * 10001)


@pytest.mark.parametrize("limitations", [
    [], LIMITATIONS[:-1], LIMITATIONS + ["extra"], list(reversed(LIMITATIONS)),
    [LIMITATIONS[0]] * len(LIMITATIONS), None, "limitations",
])
def test_limitations_are_the_exact_ordered_frozen_list(validator, generated, limitations):
    assert not validator.is_valid(_replaced(generated[0], ("limitations",), limitations))


@pytest.mark.parametrize("path,value", [
    (("sources", "dataset_sha256"), "f" * 64),
    (("analysis", "original", "correct"), 1),
    (("review_coverage", "agreed_benign"), 2),
])
def test_structural_acceptance_is_not_exact_source_replay(validator, generated, tmp_path, path, value):
    report, _, sources = generated
    assert _at(report, path) != value
    changed = _replaced(report, path, value)
    validator.validate(changed)
    supplied = tmp_path / "changed-report.json"
    supplied.write_bytes(_json_bytes(changed))
    assert verify_label_sensitivity(*sources, supplied)["matches_replay"] is False


def test_json_schema_does_not_claim_integer_token_or_id_uniqueness_checks(validator, generated):
    # JSON Schema defines integers mathematically: 16.0 is an integer value.
    # Actual integer tokens and ID uniqueness remain application obligations.
    report = _replaced(generated[0], ("analysis", "records"), 16.0)
    report["analysis"]["cases"][1]["id"] = report["analysis"]["cases"][0]["id"]
    validator.validate(report)
    assert "integer tokens" in validator.schema["$comment"]
    assert "distinct case IDs" in validator.schema["$comment"]
    assert "not source replay" in validator.schema["description"]


def test_wheel_force_includes_both_schemas_without_runtime_dependencies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    includes = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    for path in SCHEMA_INPUTS:
        assert includes[path] == f"lurebench/{path}"
    assert project["project"]["dependencies"] == []


def test_source_reproduction_inventory_contains_all_distribution_inputs():
    spec = importlib.util.spec_from_file_location(
        "label_sensitivity_source_distribution", ROOT / "scripts/check_source_distribution.py",
    )
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    sources = checker.required_sources(ROOT, "lurebench")
    for path in SOURCE_INPUTS:
        assert sources[path] == ROOT / path
        assert not sources[path].is_symlink()
        assert sources[path].read_bytes(), path


@pytest.fixture(scope="module")
def distributions(tmp_path_factory):
    # Use the installed build tools, with no dependency installation or network
    # resolution. Outputs stay outside the checkout and are never published.
    pytest.importorskip("build", reason="local distribution checks require the dev build tool")
    pytest.importorskip("hatchling", reason="local distribution checks require the build backend")
    output = tmp_path_factory.mktemp("label-sensitivity-distributions")
    expected = {path: (ROOT / path).read_bytes() for path in SOURCE_INPUTS}
    result = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--sdist", "--no-isolation",
         "--outdir", str(output)],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
        env=os.environ | {"PIP_NO_INDEX": "1", "UV_OFFLINE": "1",
                          "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    wheels, sources = list(output.glob("*.whl")), list(output.glob("*.tar.gz"))
    assert len(wheels) == len(sources) == 1
    return wheels[0], sources[0], expected


def test_built_wheel_contains_exact_modules_and_self_contained_schemas(distributions, generated):
    wheel, _, expected = distributions
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        for path in (*MODULE_INPUTS, *SCHEMA_INPUTS):
            destination = f"lurebench/{path}" if path.startswith("spec/") else path
            assert names.count(destination) == 1
            assert archive.read(destination) == expected[path]
        for path, document in zip(SCHEMA_INPUTS, (generated[1], generated[0]), strict=True):
            schema = json.loads(archive.read(f"lurebench/{path}"))
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(document)
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        assert len(metadata_names) == 1
        metadata = Parser().parsestr(archive.read(metadata_names[0]).decode("utf-8"))
        requirements = metadata.get_all("Requires-Dist", [])
        assert all("extra ==" in requirement for requirement in requirements)
        assert all(requirement.partition(";")[2].strip() in {
            'extra == "dev"', "extra == 'dev'",
        } for requirement in requirements if requirement.lower().startswith("jsonschema"))


def test_built_source_archive_retains_exact_reproduction_inputs(distributions):
    _, source_archive, expected = distributions
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    prefix = f'{project["name"]}-{project["version"]}'
    with tarfile.open(source_archive, "r:gz") as archive:
        names = archive.getnames()
        for path, payload in expected.items():
            name = f"{prefix}/{path}"
            assert names.count(name) == 1
            member = archive.getmember(name)
            assert member.isfile() and not member.issym() and not member.islnk()
            with archive.extractfile(member) as stream:
                assert stream.read() == payload


def test_runtime_comparison_needs_no_site_packages(generated):
    result = subprocess.run(
        [sys.executable, "-S", "-c",
         "import sys; "
         "from lurebench.label_sensitivity import compare_label_sensitivity; "
         "report = compare_label_sensitivity(*sys.argv[1:]); "
         "assert report['schema'] == 'lurebench-label-sensitivity-v1'; "
         "assert report['analysis']['records'] == 16; "
         "assert 'jsonschema' not in sys.modules",
         *(str(path) for path in generated[2])],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
        env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
