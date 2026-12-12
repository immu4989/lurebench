"""Frozen structure and packaging metadata; not a numerical oracle or a build.

Archive/installed-byte checks belong to the parent's final quiescent build.
These checks never build distributions while other workers are editing files.
"""

from __future__ import annotations

import importlib.util
import json
import socket
import tomllib
from copy import deepcopy
from itertools import product
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry

from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_rates import compare_label_rates, verify_label_rates
from lurebench.label_sensitivity import compare_label_sensitivity
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = "spec/label-rates-v1.schema.json"
REFERENCE_SCHEMA_PATH = "spec/label-sensitivity-v1.schema.json"
METRICS = {
    "false_positive_response": (0, "positive"),
    "false_negative_response": (1, "negative"),
    "benign_no_decision": (0, "no_decision"),
    "fraud_no_decision": (1, "no_decision"),
}
LIMITATIONS = [
    "finite_reference_rate_sensitivity_not_confidence_or_population_inference",
    "same_reference_class_and_denominator_for_both_systems",
    "all_scheduled_slots_not_answered_only_confusion_matrix_rates",
    "undefined_reference_classes_are_not_zero_rates",
    "metric_reference_and_completion_extrema_are_marginal_not_joint",
    "reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth",
    "no_relabeling_threshold_selection_new_inference_or_deployment_decision",
    "raw_reference_report_remains_private_not_anonymized",
]
PRESENT_DIRECTIONS = ("increased", "decreased", "unchanged", "unresolved")
PRESENCES = ("always_present", "sometimes_absent", "always_absent")
UNDEFINED_BOUND = {"lower": None, "upper": None, "direction": "undefined"}
SOURCE_INPUTS = (
    SCHEMA_PATH, REFERENCE_SCHEMA_PATH, "lurebench/label_rates_math.py",
    "lurebench/label_rates.py", "docs/LABEL_RATES_CONTRACT.md",
    "tests/test_label_rates_distribution.py",
)

# Describe the contract independently of both the producer and JSON Schema.
OBJECT_FIELDS = {
    (): ("schema", "reference_report", "analysis", "limitations"),
    ("analysis",): ("schema", "records", "trials_per_record", "total_observations_per_system",
                    "denominator_policy", "metrics"),
    ("analysis", "metrics"): tuple(METRICS),
}
RATE_PATHS = []
BOUND_PATHS = []
for _metric in METRICS:
    _prefix = ("analysis", "metrics", _metric)
    OBJECT_FIELDS[_prefix] = (
        "reference_label", "outcome", "class_records", "class_presence",
        "original", "observed", "completion",
    )
    OBJECT_FIELDS[*_prefix, "class_records"] = ("required", "optional", "excluded")
    RATE_PATHS.append((*_prefix, "original"))
    for _kind in ("observed", "completion"):
        BOUND_PATHS.append((*_prefix, _kind))
        OBJECT_FIELDS[*_prefix, _kind] = ("lower", "upper", "direction")
        RATE_PATHS.extend((*_prefix, _kind, endpoint) for endpoint in ("lower", "upper"))
for _path in RATE_PATHS:
    OBJECT_FIELDS[_path] = ("numerator", "denominator")

NUMERIC_LIMITS = [
    (("analysis", "records"), 1, 10000),
    (("analysis", "trials_per_record"), 1, 100),
    (("analysis", "total_observations_per_system"), 1, 50000),
]
for _metric in METRICS:
    for _field in ("required", "optional", "excluded"):
        # The shared fixture is always_present: its required count must stay >0.
        NUMERIC_LIMITS.append((("analysis", "metrics", _metric, "class_records", _field),
                               1 if _field == "required" else 0, 10000))
for _path in RATE_PATHS:
    NUMERIC_LIMITS.extend(((*_path, field), lower, upper) for field, lower, upper in (
        ("numerator", -50000, 50000), ("denominator", 1, 50000),
    ))


def _at(document, path):
    for key in path:
        document = document[key]
    return document


def _replaced(document, path, value):
    if not path:
        return value
    changed = deepcopy(document)
    _at(changed, path[:-1])[path[-1]] = value
    return changed


def _no_retrieval(uri):
    pytest.fail(f"self-contained schema attempted external retrieval: {uri}")


def _validator(schema):
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=Registry(retrieve=_no_retrieval))


@pytest.fixture(scope="module")
def validator():
    return _validator(json.loads((ROOT / SCHEMA_PATH).read_bytes()))


def _generate(root, labels, judgments):
    """Use real source admission, including trial preparation and source hashes."""
    dataset = root / "synthetic.jsonl"
    save_jsonl([
        Lure(f"case-{index}", f"Synthetic rate example {index}", label,
             "human", "phishing" if label else "benign")
        for index, label in enumerate(labels)
    ], dataset)
    sources = [dataset]
    for system, pattern in (
        ("baseline", (0.9, 0.1, "abstained", "error", "pending")),
        ("candidate", (0.9, 0.9, 0.1, "error", "pending")),
    ):
        study = root / system
        prepare_trials(dataset, study, task="fraud", name=system, context="synthetic",
                       trials=5, threshold=0.5)
        outcomes = study / "outcomes.json"
        document = json.loads(outcomes.read_bytes())
        for row in document["outcomes"]:
            value = pattern[row["trial"] - 1]
            scored = isinstance(value, float)
            row.update(status="scored" if scored else value,
                       score=value if scored else None,
                       error_code="timeout" if value == "error" else None)
        outcomes.write_bytes(_json_bytes(document))
        sources.extend((study / "plan.json", outcomes))
    evidence = root / "evidence.json"
    document = prepare_label_evidence(dataset, evidence,
                                      reviewers=["synthetic-a", "synthetic-b"],
                                      rubric="synthetic-rubric-v1")
    for row, pair in zip(document["records"], judgments, strict=True):
        row["judgments"] = list(pair)
    evidence.write_bytes(_json_bytes(document))
    sources.append(evidence)
    return compare_label_rates(*sources), tuple(sources)


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    return _generate(tmp_path_factory.mktemp("label-rates-schema"), (0, 1, 0, 1), (
        ("benign", "benign"), ("fraud", "fraud"),
        ("benign", "fraud"), ("uncertain", "unreviewed"),
    ))


def test_schema_admits_real_generated_report_and_preserves_reference(validator, generated):
    report, sources = generated
    validator.validate(report)
    assert report["reference_report"] == compare_label_sensitivity(*sources)
    assert report["limitations"] == LIMITATIONS
    assert list(report["analysis"]["metrics"]) == list(METRICS)
    assert report["analysis"]["records"] == 4
    assert report["analysis"]["trials_per_record"] == 5
    assert report["analysis"]["total_observations_per_system"] == 20
    for path, fields in OBJECT_FIELDS.items():
        assert set(_at(report, path)) == set(fields), path
    for name, (label, outcome) in METRICS.items():
        metric = report["analysis"]["metrics"][name]
        assert (metric["reference_label"], metric["outcome"]) == (label, outcome)
        assert metric["class_records"] == {"required": 1, "optional": 2, "excluded": 1}


@pytest.mark.parametrize("label,judgments,presence", [
    (1, ("benign", "benign"), ("always_present", "always_absent")),
    (0, ("fraud", "fraud"), ("always_absent", "always_present")),
    (0, ("benign", "fraud"), ("sometimes_absent", "sometimes_absent")),
])
def test_generated_reports_admit_every_class_state_and_independent_original(
        validator, tmp_path, label, judgments, presence):
    report, _ = _generate(tmp_path, (label,), (judgments,))
    validator.validate(report)
    for name, (reference, _) in METRICS.items():
        metric = report["analysis"]["metrics"][name]
        assert metric["class_presence"] == presence[reference]
        assert (metric["original"] is None) == (reference != label)
        for kind in ("observed", "completion"):
            if presence[reference] == "always_absent":
                assert metric[kind] == UNDEFINED_BOUND
            else:
                assert metric[kind]["lower"] is not None
                assert metric[kind]["upper"] is not None
                assert metric[kind]["direction"] in PRESENT_DIRECTIONS


def test_embedded_reference_schema_is_an_exact_copy_with_its_own_resource_id(validator):
    original = json.loads((ROOT / REFERENCE_SCHEMA_PATH).read_bytes())
    nested = validator.schema["$defs"]["referenceReport"]
    assert nested == original
    assert nested["$id"] == original["$id"] != validator.schema["$id"]
    assert validator.schema["properties"]["reference_report"] == {
        "$ref": "#/$defs/referenceReport",
    }


def test_all_fragment_references_resolve_in_their_own_embedded_resource(validator):
    references = []

    def walk(node, resource):
        if isinstance(node, dict):
            if "$id" in node:
                resource = node
            if "$ref" in node:
                ref = node["$ref"]
                assert ref.startswith("#/"), ref
                path = [part.replace("~1", "/").replace("~0", "~")
                        for part in ref[2:].split("/")]
                assert isinstance(_at(resource, path), dict), ref
                references.append((resource["$id"], ref))
            for child in node.values():
                walk(child, resource)
        elif isinstance(node, list):
            for child in node:
                walk(child, resource)

    walk(validator.schema, validator.schema)
    assert {uri for uri, _ in references} == {
        validator.schema["$id"], validator.schema["$defs"]["referenceReport"]["$id"],
    }


def test_schema_remains_self_contained_when_copied_alone(tmp_path, generated, monkeypatch):
    isolated = tmp_path / "standalone.schema.json"
    isolated.write_bytes((ROOT / SCHEMA_PATH).read_bytes())

    def no_network(*args, **kwargs):
        pytest.fail("structural validation attempted network access")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    validator = _validator(json.loads(isolated.read_bytes()))
    validator.validate(generated[0])
    changed = _replaced(generated[0], ("reference_report", "analysis", "schema"),
                        "lurebench-label-rates-analysis-v1")
    assert not validator.is_valid(changed)


@pytest.mark.parametrize("path", OBJECT_FIELDS)
def test_every_object_rejects_extra_fields(validator, generated, path):
    changed = deepcopy(generated[0])
    _at(changed, path)["unexpected"] = 0
    assert not validator.is_valid(changed), path


@pytest.mark.parametrize("path,field", [
    (path, field) for path, fields in OBJECT_FIELDS.items() for field in fields
])
def test_every_field_is_required(validator, generated, path, field):
    changed = deepcopy(generated[0])
    del _at(changed, path)[field]
    assert not validator.is_valid(changed), (*path, field)


@pytest.mark.parametrize("path", OBJECT_FIELDS)
@pytest.mark.parametrize("value", [[], "object", 0, True, None])
def test_objects_reject_wrong_types_except_nullable_original(validator, generated, path, value):
    changed = _replaced(generated[0], path, value)
    if path and path[-1] == "original" and value is None:
        validator.validate(changed)
    else:
        assert not validator.is_valid(changed), (path, value)


@pytest.mark.parametrize("path,lower,upper", NUMERIC_LIMITS)
def test_integer_fields_enforce_scalar_types_and_inclusive_bounds(
        validator, generated, path, lower, upper):
    for value in (lower, upper):
        validator.validate(_replaced(generated[0], path, value))
    for value in (lower - 1, upper + 1, True, False, 0.5, "1", None, [], {}):
        assert not validator.is_valid(_replaced(generated[0], path, value)), (path, value)


@pytest.mark.parametrize("name", METRICS)
def test_metric_label_outcome_and_presence_are_exact(validator, generated, name):
    label, outcome = METRICS[name]
    prefix = ("analysis", "metrics", name)
    for value in (1 - label, -1, 2, True, False, "0", None, 0.5):
        assert not validator.is_valid(_replaced(generated[0], (*prefix, "reference_label"), value))
    for value in (None, 0, "answered", "no-decision", *(set(("positive", "negative", "no_decision")) - {outcome})):
        assert not validator.is_valid(_replaced(generated[0], (*prefix, "outcome"), value))
    for value in (None, 0, True, "", "present", "undefined"):
        assert not validator.is_valid(_replaced(generated[0], (*prefix, "class_presence"), value))


@pytest.mark.parametrize("path", BOUND_PATHS)
def test_present_directions_are_exact_but_not_an_arithmetic_check(validator, generated, path):
    for value in PRESENT_DIRECTIONS:
        validator.validate(_replaced(generated[0], (*path, "direction"), value))
    for value in ("undefined", "improved", "winner", "", None, True, 0):
        assert not validator.is_valid(_replaced(generated[0], (*path, "direction"), value))


def _with_presence(report, name, presence):
    changed = deepcopy(report)
    metric = changed["analysis"]["metrics"][name]
    metric["class_presence"] = presence
    metric["class_records"] = {
        "always_present": {"required": 1, "optional": 2, "excluded": 1},
        "sometimes_absent": {"required": 0, "optional": 3, "excluded": 1},
        "always_absent": {"required": 0, "optional": 0, "excluded": 4},
    }[presence]
    if presence == "always_absent":
        metric["observed"] = deepcopy(UNDEFINED_BOUND)
        metric["completion"] = deepcopy(UNDEFINED_BOUND)
    return changed


@pytest.mark.parametrize("name,presence", list(product(METRICS, PRESENCES)))
def test_class_presence_requires_matching_count_conditions(validator, generated, name, presence):
    report = _with_presence(generated[0], name, presence)
    validator.validate(report)
    prefix = ("analysis", "metrics", name, "class_records")
    invalid = {
        "always_present": (("required", 0),),
        "sometimes_absent": (("required", 1), ("optional", 0)),
        "always_absent": (("required", 1), ("optional", 1)),
    }[presence]
    for field, value in invalid:
        assert not validator.is_valid(_replaced(report, (*prefix, field), value))


@pytest.mark.parametrize("name,presence,kind", list(product(
    METRICS, PRESENCES, ("observed", "completion"),
)))
def test_absent_bounds_are_null_undefined_and_present_bounds_are_rates(
        validator, generated, name, presence, kind):
    report = _with_presence(generated[0], name, presence)
    path = ("analysis", "metrics", name, kind)
    validator.validate(report)
    if presence == "always_absent":
        for endpoint in ("lower", "upper"):
            changed = _replaced(report, (*path, endpoint), {"numerator": 0, "denominator": 5})
            assert not validator.is_valid(changed)
        for direction in PRESENT_DIRECTIONS:
            assert not validator.is_valid(_replaced(report, (*path, "direction"), direction))
        assert not validator.is_valid(_replaced(report, path, _at(generated[0], path)))
    else:
        for endpoint in ("lower", "upper"):
            assert not validator.is_valid(_replaced(report, (*path, endpoint), None))
        assert not validator.is_valid(_replaced(report, path, UNDEFINED_BOUND))
    for value in (None, {}, [], 0):
        assert not validator.is_valid(_replaced(report, path, value))


@pytest.mark.parametrize("path,value", [
    (("schema",), "lurebench-label-rates-v2"),
    (("analysis", "schema"), "lurebench-label-sensitivity-analysis-v1"),
    (("analysis", "denominator_policy"), "answered_slots"),
    (("reference_report",), None),
    (("reference_report", "schema"), "lurebench-label-rates-v1"),
    (("reference_report", "task"), "provenance"),
    (("reference_report", "sources", "dataset_sha256"), "A" * 64),
    (("reference_report", "analysis", "cases", 0, "allowed_labels"), [1, 0]),
    (("reference_report", "analysis", "cases", 0, "baseline", "positive"), True),
    (("reference_report", "analysis", "cases", 0, "baseline", "positive"), 101),
    (("reference_report", "analysis", "cases", 0, "baseline"), {}),
    (("reference_report", "analysis", "cases", 0, "observed", "correct"),
     {"lower": 0, "upper": 1, "direction": "undefined"}),
])
def test_frozen_identifiers_and_nested_reference_constraints_are_enforced(
        validator, generated, path, value):
    assert not validator.is_valid(_replaced(generated[0], path, value))


@pytest.mark.parametrize("limitations", [
    [], LIMITATIONS[:-1], LIMITATIONS + ["extra"], list(reversed(LIMITATIONS)),
    [LIMITATIONS[0]] * len(LIMITATIONS), None, "limitations", {},
])
def test_limitations_are_the_exact_ordered_list(validator, generated, limitations):
    assert not validator.is_valid(_replaced(generated[0], ("limitations",), limitations))


@pytest.mark.parametrize("path,value", [
    (("analysis", "records"), 99),
    (("analysis", "metrics", "false_positive_response", "class_records", "excluded"), 999),
    (("analysis", "metrics", "false_positive_response", "original"),
     {"numerator": 2, "denominator": 1}),
    (("analysis", "metrics", "false_positive_response", "original", "denominator"), 3),
    (("analysis", "metrics", "false_positive_response", "observed", "direction"), "decreased"),
    (("reference_report", "sources", "dataset_sha256"), "f" * 64),
    (("reference_report", "analysis", "original", "correct"), 999),
])
def test_structural_acceptance_does_not_claim_arithmetic_or_source_replay(
        validator, generated, tmp_path, path, value):
    report, sources = generated
    assert _at(report, path) != value
    changed = _replaced(report, path, value)
    validator.validate(changed)
    supplied = tmp_path / "structurally-valid-not-replayed.json"
    supplied.write_bytes(_json_bytes(changed))
    assert verify_label_rates(*sources, supplied)["matches_replay"] is False


def test_schema_does_not_claim_actual_integer_tokens_or_unique_ids(validator, generated):
    changed = deepcopy(generated[0])
    changed["analysis"]["records"] = float(changed["analysis"]["records"])
    metric = changed["analysis"]["metrics"]["false_positive_response"]
    metric["reference_label"] = 0.0
    metric["original"] = {key: float(value) for key, value in metric["original"].items()}
    cases = changed["reference_report"]["analysis"]["cases"]
    cases[1]["id"] = cases[0]["id"]
    validator.validate(json.loads(json.dumps(changed)))
    assert "actual integer tokens" in validator.schema["$comment"]
    assert "distinct case IDs" in validator.schema["$comment"]
    assert "not source replay" in validator.schema["description"]
    assert "abs(numerator)<=denominator" in validator.schema["$comment"]


@pytest.mark.parametrize("path", RATE_PATHS)
def test_zero_numerators_and_unreduced_fractions_keep_positive_denominators(
        validator, generated, path):
    for numerator, denominator in ((0, 5), (-2, 10), (2, 10)):
        validator.validate(_replaced(generated[0], path, {
            "numerator": numerator, "denominator": denominator,
        }))
    for value in ("2/10", [2, 10], 0.2, {"numerator": 0, "denominator": 0}):
        assert not validator.is_valid(_replaced(generated[0], path, value))


def test_wheel_metadata_force_includes_exact_schema_destinations_without_runtime_dependencies():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    includes = project["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    for path in (SCHEMA_PATH, REFERENCE_SCHEMA_PATH):
        assert includes[path] == f"lurebench/{path}"
        assert list(includes.values()).count(f"lurebench/{path}") == 1
        assert (ROOT / path).is_file() and not (ROOT / path).is_symlink()
    assert project["project"]["dependencies"] == []


def test_source_reproduction_inventory_contains_distribution_inputs_without_building():
    spec = importlib.util.spec_from_file_location(
        "label_rates_source_distribution", ROOT / "scripts/check_source_distribution.py",
    )
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    sources = checker.required_sources(ROOT, "lurebench")
    for path in SOURCE_INPUTS:
        assert sources[path] == ROOT / path
        assert not sources[path].is_symlink()
        assert sources[path].read_bytes(), path
