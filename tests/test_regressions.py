"""Development regression expectations never become held-out performance claims."""
import copy
import json
import math
import os
from pathlib import Path

import pytest

from lurebench import regressions
from lurebench.cli import main
from lurebench.corpus import build_core, gate
from lurebench.corpus_v2 import build_core_v2
from lurebench.predictions import prediction_template
from lurebench.schema import Lure, save_jsonl


def records():
    return [
        Lure(id="positive", text="Synthetic account demand at <<link>>", label=1,
             source="ai", generator="synthetic-fixture", typology="phishing",
             meta={"evaluation_role": "development_regression", "synthetic": True,
                   "license": "Apache-2.0", "family_id": "family-a",
                   "label_review": "synthetic_fixture", "review": "pending"}),
        Lure(id="negative", text="Synthetic routine appointment reminder", label=0,
             source="ai", generator="synthetic-fixture", typology="benign",
             meta={"evaluation_role": "development_regression", "synthetic": True,
                   "license": "Apache-2.0", "family_id": "family-b",
                   "label_review": "synthetic_fixture", "review": "pending"}),
    ]


def fixture(tmp_path, *, scores=(.9, .1), threshold=.5):
    dataset, plan, predictions = (tmp_path / name for name in (
        "cases.jsonl", "plan.json", "predictions.json",
    ))
    save_jsonl(records(), dataset)
    regressions.prepare_regressions(
        dataset, plan, name="synthetic", context="fixture-not-performance", threshold=threshold,
    )
    value = prediction_template(dataset, task="fraud", name="synthetic",
                                context="fixture-not-performance")
    for row, score in zip(value["records"], scores, strict=True):
        row.update(score=score, status="abstained" if score is None else "scored")
    predictions.write_text(json.dumps(value))
    return dataset, plan, predictions


@pytest.mark.parametrize("scores,expected", [
    ((.9, .1), (2, 0, 0)), ((.1, .9), (0, 2, 0)),
    ((None, None), (0, 0, 2)), ((.9, None), (1, 0, 1)),
    ((.5, math.nextafter(.5, 0)), (2, 0, 0)), ((0., 0.), (1, 1, 0)),
])
def test_exact_expectations_keep_abstentions_visible(tmp_path, scores, expected):
    dataset, plan, predictions = fixture(tmp_path, scores=scores)
    report = tmp_path / "report.json"
    value = regressions.write_regression_report(dataset, plan, predictions, report)
    counts = value["counts"]
    assert (counts["passed"], counts["mismatched"], counts["abstained"]) == expected
    assert counts["cases"] == counts["passed"] + counts["failed"] == 2
    assert value["expectations_met"] is (expected[0] == 2)
    assert counts["declared_lineage_components"] == 2
    assert "accuracy" not in value and "confidence" not in value
    serialized = report.read_text()
    assert "Synthetic account demand" not in serialized and str(tmp_path) not in serialized
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (dataset, plan, predictions, report)}
    checked = regressions.verify_regressions(dataset, plan, predictions, report)
    assert checked["matches_replay"] is True
    assert checked["expectations_met"] == value["expectations_met"]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before}
    if os.name == "posix":
        assert plan.stat().st_mode & 0o777 == report.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("field,value", [
    ("evaluation_role", "heldout"), ("synthetic", 1), ("synthetic", False),
    ("license", ""), ("license", None), ("family_id", ""), ("family_id", []),
    ("label_review", "unreviewed"), ("label_review", None),
])
def test_required_provenance_declared_before_outputs(tmp_path, field, value):
    sample = records()
    sample[0].meta[field] = value
    dataset, output = tmp_path / "cases.jsonl", tmp_path / "plan.json"
    save_jsonl(sample, dataset)
    with pytest.raises(ValueError):
        regressions.prepare_regressions(dataset, output, name="x", context="y", threshold=.5)
    assert not output.exists()


@pytest.mark.parametrize("field,value", [
    ("threshold", True), ("threshold", -1), ("threshold", 2), ("threshold", None),
    ("purpose", "heldout_accuracy"), ("task", "provenance"), ("dataset_sha256", "0" * 64),
    ("schema", "wrong"),
])
def test_malformed_plan_rejects_without_report(tmp_path, field, value):
    dataset, plan, predictions = fixture(tmp_path)
    payload = json.loads(plan.read_text())
    payload[field] = value
    plan.write_text(json.dumps(payload))
    output = tmp_path / "report.json"
    with pytest.raises((ValueError, TypeError)):
        regressions.write_regression_report(dataset, plan, predictions, output)
    assert not output.exists()


@pytest.mark.parametrize("change", ["missing", "duplicate", "unknown", "wrong-text", "pending", "error"])
def test_incomplete_predictions_cannot_drop_cases(tmp_path, change):
    dataset, plan, predictions = fixture(tmp_path)
    payload = json.loads(predictions.read_text())
    if change == "missing":
        payload["records"].pop()
    elif change == "duplicate":
        payload["records"].append(copy.deepcopy(payload["records"][0]))
    elif change == "unknown":
        payload["records"][0]["id"] = "not-present"
    elif change == "wrong-text":
        payload["records"][0]["text_sha256"] = "a" * 64
    else:
        payload["records"][0].update(status=change, score=None)
    predictions.write_text(json.dumps(payload))
    with pytest.raises(ValueError):
        regressions.evaluate_regressions(dataset, plan, predictions)


@pytest.mark.parametrize("change", ["task", "detector", "label", "text", "boolean-label"])
def test_bindings_cannot_be_relabelled(tmp_path, change):
    dataset, plan, predictions = fixture(tmp_path)
    if change in {"task", "detector"}:
        value = json.loads(predictions.read_text())
        if change == "task":
            value["task"] = "provenance"
        else:
            value["detector"]["context"] = "different-run"
        predictions.write_text(json.dumps(value))
    elif change == "boolean-label":
        value = json.loads(plan.read_text())
        value["cases"][0]["expected_label"] = False
        plan.write_text(json.dumps(value))
    else:
        sample = records()
        if change == "label":
            sample[0].label, sample[0].typology = 0, "benign"
        else:
            sample[0].text += " changed"
        save_jsonl(sample, dataset)
    with pytest.raises(ValueError):
        regressions.evaluate_regressions(dataset, plan, predictions)


def test_report_tampering_detected_without_overwrite(tmp_path):
    paths = fixture(tmp_path, scores=(None, .1))
    report = tmp_path / "report.json"
    result = regressions.write_regression_report(*paths, report)
    result["expectations_met"] = True
    report.write_text(json.dumps(result))
    assert regressions.verify_regressions(*paths, report)["matches_replay"] is False
    before = report.read_bytes()
    with pytest.raises(FileExistsError):
        regressions.write_regression_report(*paths, report)
    assert report.read_bytes() == before


@pytest.mark.parametrize("review", [None, "approved", "pending", "flagged"])
def test_regression_role_blocks_both_builders_even_if_review_is_approved(tmp_path, review):
    sample = records()
    sample[0].meta["review"] = review
    with pytest.raises(ValueError, match="regression"):
        gate(sample)
    dataset = tmp_path / "cases.jsonl"
    save_jsonl(sample, dataset)
    for builder in (build_core, build_core_v2):
        with pytest.raises(ValueError, match="regression"):
            builder([str(dataset)])


def test_case_budget_and_duplicate_ids(tmp_path, monkeypatch):
    dataset = tmp_path / "cases.jsonl"
    sample = records()
    save_jsonl(sample, dataset)
    monkeypatch.setattr(regressions, "MAX_CASES", 1)
    with pytest.raises(ValueError, match="1000"):
        regressions._records(dataset)
    monkeypatch.setattr(regressions, "MAX_CASES", 1000)
    sample[1].id = sample[0].id
    save_jsonl(sample, dataset)
    with pytest.raises(ValueError):
        regressions._records(dataset)


def test_changed_second_dataset_read_rejected(tmp_path, monkeypatch):
    paths = fixture(tmp_path)
    original = regressions._admit_bytes

    def changed(*args):
        cache, receipt = original(*args)
        receipt["sources"]["dataset_sha256"] = "0" * 64
        return cache, receipt

    monkeypatch.setattr(regressions, "_admit_bytes", changed)
    with pytest.raises(ValueError, match="changed"):
        regressions.evaluate_regressions(*paths)


def test_output_byte_limit_prevents_publication(tmp_path, monkeypatch):
    dataset = tmp_path / "cases.jsonl"
    save_jsonl(records(), dataset)
    monkeypatch.setattr(regressions, "MAX_ARTIFACT_BYTES", 10)
    output = tmp_path / "plan.json"
    with pytest.raises(ValueError, match="byte limit"):
        regressions.prepare_regressions(dataset, output, name="x", context="y", threshold=.5)
    assert not output.exists()


@pytest.mark.parametrize("scores,code", [((.9, .1), 0), ((None, .1), 1)])
def test_cli_exit_codes_and_read_only_verify(tmp_path, capsys, scores, code):
    dataset, plan, predictions = fixture(tmp_path, scores=scores)
    report = tmp_path / "report.json"
    common = ["--dataset", str(dataset), "--plan", str(plan), "--predictions", str(predictions)]
    assert main(["check-regressions", *common, "--out", str(report)]) == code
    capsys.readouterr()
    assert main(["verify-regressions", *common, "--report", str(report)]) == code
    assert json.loads(capsys.readouterr().out)["matches_replay"] is True
    report.write_bytes(b"{}")
    assert main(["verify-regressions", *common, "--report", str(report)]) == 2


def test_cli_prepare_and_error_do_not_echo_private_values(tmp_path, capsys):
    dataset = tmp_path / "cases.jsonl"
    save_jsonl(records(), dataset)
    args = ["prepare-regressions", "--dataset", str(dataset), "--out", str(tmp_path / "plan.json"),
            "--detector-name", "fixture", "--context", "synthetic", "--threshold", ".5"]
    assert main(args) == 0
    capsys.readouterr()
    sample = records()
    sample[0].meta["license"] = "PRIVATE_CANARY\n"
    save_jsonl(sample, dataset)
    assert main(args) == 2
    assert "PRIVATE_CANARY" not in capsys.readouterr().err


def test_public_illustrative_cases_have_explicit_development_role():
    dataset = Path(__file__).parents[1] / "data/samples/regression.jsonl"
    sample, _, families = regressions._records(dataset)
    assert len(sample) == 6 and families == 3
    assert all(item.source == "ai" and item.meta["review"] == "pending" for item in sample)
    assert any("\u200b" in item.text for item in sample)
    assert not any("http://" in item.text or "https://" in item.text or "@" in item.text for item in sample)


@pytest.mark.parametrize("threshold", [0., .5, 1.])
def test_complete_small_outcome_grid_matches_independent_oracle(tmp_path, threshold):
    import itertools

    dataset, plan, predictions = fixture(tmp_path, threshold=threshold)
    template = json.loads(predictions.read_text())
    for scores in itertools.product((None, 0., .49, .5, 1.), repeat=2):
        payload = copy.deepcopy(template)
        expected = {"passed": 0, "mismatched": 0, "abstained": 0}
        for row, score, label in zip(payload["records"], scores, (1, 0), strict=True):
            row.update(status="abstained" if score is None else "scored", score=score)
            if score is None:
                expected["abstained"] += 1
            elif (score >= threshold) == bool(label):
                expected["passed"] += 1
            else:
                expected["mismatched"] += 1
        predictions.write_text(json.dumps(payload))
        observed = regressions.evaluate_regressions(dataset, plan, predictions)
        assert {name: observed["counts"][name] for name in expected} == expected
        assert observed["expectations_met"] == (expected["passed"] == 2)


@pytest.mark.parametrize("name", ["plan", "report"])
def test_public_artifact_shapes_match_reference_json_schema(tmp_path, name):
    jsonschema = pytest.importorskip("jsonschema")
    paths = fixture(tmp_path)
    report = regressions.evaluate_regressions(*paths)
    value = json.loads(paths[1].read_text()) if name == "plan" else report
    schema_path = Path(__file__).parents[1] / "spec" / f"regression-{name}-v1.schema.json"
    schema = json.loads(schema_path.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema).validate(value)
    changed = copy.deepcopy(value)
    changed["cases"][0]["expected_label"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(schema).validate(changed)


@pytest.mark.parametrize("name", ["dataset", "plan", "predictions"])
def test_regression_input_symlinks_are_rejected(tmp_path, name):
    paths = list(fixture(tmp_path))
    index = {"dataset": 0, "plan": 1, "predictions": 2}[name]
    link = tmp_path / "linked-input"
    link.symlink_to(paths[index])
    paths[index] = link
    with pytest.raises(ValueError):
        regressions.evaluate_regressions(*paths)


def test_grouped_cases_do_not_claim_independent_observations(tmp_path):
    dataset, plan, predictions = fixture(tmp_path)
    sample = records()
    sample[1].meta["family_id"] = sample[0].meta["family_id"]
    save_jsonl(sample, dataset)
    new_plan = tmp_path / "grouped-plan.json"
    regressions.prepare_regressions(dataset, new_plan, name="synthetic",
                                   context="fixture-not-performance", threshold=.5)
    value = prediction_template(dataset, task="fraud", name="synthetic",
                                context="fixture-not-performance")
    for row in value["records"]:
        row.update(status="abstained", score=None)
    predictions.write_text(json.dumps(value))
    report = regressions.evaluate_regressions(dataset, new_plan, predictions)
    assert report["counts"]["declared_lineage_components"] == 1
    assert report["counts"]["cases"] == report["counts"]["abstained"] == 2


@pytest.mark.parametrize("source,generator", [("ai", None), ("human", "a-model")])
def test_authorship_declarations_must_be_consistent(tmp_path, source, generator):
    sample = records()
    sample[0].source, sample[0].generator = source, generator
    dataset = tmp_path / "cases.jsonl"
    save_jsonl(sample, dataset)
    with pytest.raises(ValueError):
        regressions._records(dataset)


def test_public_in_memory_plan_matches_published_plan_without_writes(tmp_path):
    dataset, plan, _ = fixture(tmp_path)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in tmp_path.iterdir()}
    value = regressions.regression_plan(
        dataset, name="synthetic", context="fixture-not-performance", threshold=.5,
    )
    assert value == json.loads(plan.read_bytes())
    loaded, digest, families = regressions.load_regression_cases(dataset)
    assert len(loaded) == 2 and families == 2 and digest == value["dataset_sha256"]
    assert before == {
        path: (path.read_bytes(), path.stat().st_mtime_ns) for path in tmp_path.iterdir()
    }
