"""Repeated Inspect attempts must not be replaced by epoch means or successful retries."""
import copy
import json
import os
import socket
from pathlib import Path

import pytest

from lurebench.cli import main
from lurebench.inspect_trials import PROFILE, convert_inspect_trials, verify_inspect_trials
from lurebench.predictions import _sha
from lurebench.trials import evaluate_trials, prepare_trials

FIXTURE = Path(__file__).parent / "fixtures/inspect"


@pytest.fixture
def sources(tmp_path):
    dataset, log = tmp_path / "messages.jsonl", tmp_path / "inspect.json"
    dataset.write_bytes((FIXTURE / "messages.jsonl").read_bytes())
    study = tmp_path / "study"
    prepare_trials(dataset, study, task="fraud", name="synthetic/no-model-executed",
                   context="synthetic reviewed configuration", trials=3, threshold=0.5)
    plan = study / "plan.json"
    value = json.loads((FIXTURE / "probabilities.json").read_bytes())
    declaration = value["eval"]["metadata"]["lurebench"]
    declaration.update(schema=PROFILE, plan_sha256=_sha(plan.read_bytes()))
    value["metadata"]["lurebench"] = copy.deepcopy(declaration)
    value["eval"]["config"].update(epochs=3, score_on_error=False)
    value["total_samples"] = 6
    value["results"].update(total_samples=6, completed_samples=5)
    originals = value["samples"]
    value["samples"] = []
    for epoch in (1, 2, 3):
        for original in originals:
            sample = copy.deepcopy(original)
            sample["epoch"] = epoch
            sample["scores"]["fraud_probability"]["value"] = 0.8 if epoch == 1 else 0.2
            if epoch == 3 and sample["id"] == "synthetic-2":
                sample["scores"] = {}
                sample["error"] = {"message": "private failure", "traceback": "private trace",
                                   "traceback_ansi": "private color trace"}
            value["samples"].append(sample)
    log.write_text(json.dumps(value))
    return dataset, plan, log


def change(log, mutation):
    value = json.loads(log.read_bytes())
    mutation(value)
    log.write_text(json.dumps(value))


def test_full_grid_roundtrip_preserves_flips_and_errors(sources, tmp_path):
    bundle = tmp_path / "converted"
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in sources}
    result = convert_inspect_trials(*sources, bundle)
    assert result["state"] == "completed_with_errors"
    assert result["counts"] == {"scored": 5, "error": 1, "abstained": 0, "pending": 0}
    assert verify_inspect_trials(*sources, bundle)["matches_replay"]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in sources}
    outcome_raw = (bundle / "outcomes.json").read_bytes()
    outcomes = json.loads(outcome_raw)["outcomes"]
    assert [r["score"] for r in outcomes] == [0.8, 0.2, 0.2, 0.8, 0.2, None]
    assert [r["trial"] for r in outcomes] == [1, 2, 3, 1, 2, 3]
    assert outcomes[-1]["error_code"] == "other"
    report = evaluate_trials(sources[0], sources[1], bundle / "outcomes.json")
    assert report["state"] == "completed_with_errors"
    assert report["case_reliability"]["decision_flip"]["lower_count"] == 2
    assert report["attempts"]["planned_observations"] == 6
    assert report["attempts"]["correct_response_fraction"]["denominator"] == 6
    assert all(term not in outcome_raw for term in (b"private", b"Synthetic test", b"target"))
    assert str(tmp_path) not in json.dumps(result)
    if os.name == "posix":
        assert bundle.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in bundle.iterdir())


MUTATIONS = [
    lambda v: v.update(version=True),
    lambda v: v.update(status="error"),
    lambda v: v.update(error={}),
    lambda v: v.update(invalidated=0),
    lambda v: v.update(log_updates=[{}]),
    lambda v: v.update(config_updates=[{}]),
    lambda v: v["eval"]["packages"].update(inspect_ai="0.3.292"),
    lambda v: v["eval"].update(run_id=""),
    lambda v: v["eval"].update(model="different"),
    lambda v: v["eval"].update(shards={}),
    lambda v: v["eval"]["config"].update(epochs=True),
    lambda v: v["eval"]["config"].update(epochs=2),
    lambda v: v["eval"]["config"].update(retry_on_error=1),
    lambda v: v["eval"]["config"].update(retry_on_error=None),
    lambda v: v["eval"]["config"].update(retry_on_error=False),
    lambda v: v["eval"]["config"].update(score_on_error=True),
    lambda v: v["eval"]["config"].update(sample_id=["synthetic-1"]),
    lambda v: v["eval"]["config"].update(limit=1),
    lambda v: v["eval"]["config"].update(log_samples=False),
    lambda v: v["eval"]["metadata"]["lurebench"].update(plan_sha256="0" * 64),
    lambda v: v["eval"]["metadata"]["lurebench"].update(task="provenance"),
    lambda v: v["eval"]["metadata"]["lurebench"].update(score_semantics="correctness"),
    lambda v: v["eval"]["metadata"]["lurebench"].update(scorer=" "),
    lambda v: v["metadata"].update(lurebench={}),
    lambda v: v["eval"]["dataset"].update(samples=6),
    lambda v: v["eval"]["dataset"].update(sample_ids=["synthetic-1", "synthetic-1"]),
    lambda v: v.update(total_samples=5),
    lambda v: v["results"].update(total_samples=5),
    lambda v: v["results"].update(completed_samples=6),
    lambda v: v["results"].update(logged_samples=5),
    lambda v: v["results"].update(early_stopping={}),
    lambda v: v["results"].update(sample_reductions=[]),
    lambda v: v["samples"].pop(),
    lambda v: v["samples"].append(copy.deepcopy(v["samples"][0])),
    lambda v: v["samples"][1].update(id="synthetic-1"),
    lambda v: v["samples"][0].update(id=1),
    lambda v: v["samples"][0].update(id=[]),
    lambda v: v["samples"][0].update(epoch=True),
    lambda v: v["samples"][0].update(epoch=0),
    lambda v: v["samples"][0].update(epoch=4),
    lambda v: v["samples"][0].update(input="changed"),
    lambda v: v["samples"][0].update(invalidation={}),
    lambda v: v["samples"][0].update(limit={"type": "time"}),
    lambda v: v["samples"][0].update(error_retries=[{}]),
    lambda v: v["samples"][0].update(model_fallbacks=[{}]),
    lambda v: v["samples"][0].update(score={"value": 0.8}),
    lambda v: v["samples"][0].update(transcript={}),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(history=[{}]),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(reason="excluded"),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=True),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=None),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value="0.8"),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=1.1),
    lambda v: v["samples"][-1]["error"].update(message=None),
    lambda v: v["samples"][-1].update(scores={"fraud_probability": {"value": 0.1}}),
]


@pytest.mark.parametrize("mutation", MUTATIONS)
def test_ambiguous_or_lossy_conversion_rejects_before_output(sources, tmp_path, mutation):
    change(sources[2], mutation)
    output = tmp_path / "absent"
    with pytest.raises(ValueError):
        convert_inspect_trials(*sources, output)
    assert not output.exists()


@pytest.mark.parametrize("raw", [b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}',
                                 b'{"x":"\\ud800"}', b'\xff', b'[' * 200, b'PK\x03\x04'])
def test_strict_json_rejects_before_output(sources, tmp_path, raw):
    sources[2].write_bytes(raw)
    with pytest.raises(ValueError):
        convert_inspect_trials(*sources, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_aggregate_values_never_substitute_for_individual_attempts(sources, tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    convert_inspect_trials(*sources, first)
    def mutate(value):
        value["samples"].reverse()
        value["results"]["scores"] = [{"name": "fraud_probability", "metrics": {"mean": 1}}]
        value["reductions"] = [{"scorer": "fraud_probability", "reducer": "mean", "samples": []}]
    change(sources[2], mutate)
    result = convert_inspect_trials(*sources, second)
    assert (first / "outcomes.json").read_bytes() == (second / "outcomes.json").read_bytes()
    assert (first / "conversion.json").read_bytes() != (second / "conversion.json").read_bytes()
    assert not verify_inspect_trials(*sources, first)["matches_replay"]
    assert any("not_validated_or_imported" in text for text in result["limitations"])


@pytest.mark.parametrize("filename", ["outcomes.json", "conversion.json"])
def test_replay_is_read_only_and_exact(sources, tmp_path, filename):
    bundle = tmp_path / "converted"
    convert_inspect_trials(*sources, bundle)
    target = bundle / filename
    target.write_bytes(target.read_bytes() + b" ")
    before = target.read_bytes(), target.stat().st_mtime_ns
    assert not verify_inspect_trials(*sources, bundle)["matches_replay"]
    assert (target.read_bytes(), target.stat().st_mtime_ns) == before
    with pytest.raises(FileExistsError):
        convert_inspect_trials(*sources, bundle)


def test_cli_retains_nonzero_failure_accounting_and_replay_semantics(sources, tmp_path, capsys):
    args = ["--dataset", str(sources[0]), "--plan", str(sources[1]), "--log", str(sources[2])]
    bundle = tmp_path / "converted"
    assert main(["convert-inspect-trials", *args, "--out", str(bundle)]) == 1
    assert main(["verify-inspect-trials", *args, "--bundle", str(bundle)]) == 0
    (bundle / "outcomes.json").write_text("{}")
    assert main(["verify-inspect-trials", *args, "--bundle", str(bundle)]) == 1
    change(sources[2], lambda v: v["samples"][0].update(input="private-secret"))
    assert main(["convert-inspect-trials", *args, "--out", str(bundle)]) == 2
    assert "private-secret" not in capsys.readouterr().err


def test_all_errors_are_not_a_clean_or_zero_denominator_pass(sources, tmp_path):
    def mutate(value):
        error = value["samples"][-1]["error"]
        for sample in value["samples"]:
            sample.update(error=error, scores={})
        value["results"].update(completed_samples=0, scores=[])
        value["reductions"] = []
    change(sources[2], mutate)
    bundle = tmp_path / "converted"
    assert convert_inspect_trials(*sources, bundle)["counts"]["error"] == 6
    report = evaluate_trials(*sources[:2], bundle / "outcomes.json")
    assert report["attempts"]["answered_only_accuracy"]["value"] is None
    assert report["state"] == "completed_with_errors"


def test_changed_source_detected_before_creating_bundle(sources, tmp_path, monkeypatch):
    import lurebench.inspect_trials as bridge
    original = bridge._inputs
    calls = 0
    def capture(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            sources[2].write_bytes(sources[2].read_bytes() + b" ")
        return original(*args)
    monkeypatch.setattr(bridge, "_inputs", capture)
    with pytest.raises(ValueError, match="changed"):
        convert_inspect_trials(*sources, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_converter_has_no_network_or_sdk_execution(sources, tmp_path, monkeypatch):
    import builtins
    original = builtins.__import__
    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"inspect_ai", "torch", "transformers", "openai"}:
            pytest.fail("conversion imported an execution framework")
        return original(name, *args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail("conversion accessed the network")
    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    bundle = tmp_path / "converted"
    convert_inspect_trials(*sources, bundle)
    assert verify_inspect_trials(*sources, bundle)["matches_replay"]


def test_completed_conversion_cli_returns_zero(sources, tmp_path):
    def mutate(value):
        value["samples"][-1].pop("error")
        value["samples"][-1]["scores"] = {"fraud_probability": {"value": 0.2}}
        value["results"]["completed_samples"] = 6
    change(sources[2], mutate)
    assert main(["convert-inspect-trials", "--dataset", str(sources[0]), "--plan", str(sources[1]),
                 "--log", str(sources[2]), "--out", str(tmp_path / "converted")]) == 0


@pytest.mark.parametrize("index", [0, 1, 2])
def test_symlink_input_rejected(sources, tmp_path, index):
    linked = tmp_path / "link"
    linked.symlink_to(sources[index])
    modified = list(sources)
    modified[index] = linked
    with pytest.raises((ValueError, OSError)):
        convert_inspect_trials(*modified, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("kind", ["extra", "missing", "symlink", "bundle-link"])
def test_bundle_shape_and_links_reject(sources, tmp_path, kind):
    bundle = tmp_path / "converted"
    convert_inspect_trials(*sources, bundle)
    if kind == "extra":
        (bundle / "unexpected.json").write_text("{}")
    elif kind == "missing":
        (bundle / "conversion.json").unlink()
    elif kind == "symlink":
        (bundle / "conversion.json").rename(tmp_path / "retained.json")
        (bundle / "conversion.json").symlink_to(tmp_path / "retained.json")
    else:
        (tmp_path / "link").symlink_to(bundle, target_is_directory=True)
        bundle = tmp_path / "link"
    with pytest.raises((ValueError, OSError)):
        verify_inspect_trials(*sources, bundle)


@pytest.mark.parametrize("limit", ["MAX_DATASET_BYTES", "MAX_LOG_BYTES", "MAX_PLAN_BYTES",
                                  "MAX_OUTCOMES_BYTES"])
def test_input_and_output_bounds_fail_before_creation(sources, tmp_path, monkeypatch, limit):
    import lurebench.inspect_trials as bridge
    monkeypatch.setattr(bridge, limit, 1)
    with pytest.raises(ValueError):
        convert_inspect_trials(*sources, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_plan_grid_budget_is_checked_before_rows(sources, tmp_path):
    plan = json.loads(sources[1].read_bytes())
    plan["trials"] = 101
    sources[1].write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="work bounds"):
        convert_inspect_trials(*sources, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_bundle_mutation_during_replay_is_rejected(sources, tmp_path, monkeypatch):
    import lurebench.inspect_trials as bridge
    bundle = tmp_path / "converted"
    convert_inspect_trials(*sources, bundle)
    original = bridge._convert
    def changed(*args):
        result = original(*args)
        (bundle / "outcomes.json").write_bytes(b"{}")
        return result
    monkeypatch.setattr(bridge, "_convert", changed)
    with pytest.raises(ValueError, match="changed"):
        verify_inspect_trials(*sources, bundle)
    assert (bundle / "outcomes.json").read_bytes() == b"{}"


def test_profile_shape_and_emitted_outcomes_validate(sources, tmp_path):
    from jsonschema import Draft202012Validator
    root = Path(__file__).parents[1] / "spec"
    declaration = json.loads(sources[2].read_bytes())["eval"]["metadata"]["lurebench"]
    profile = json.loads((root / "inspect-trials-profile-v1.schema.json").read_bytes())
    Draft202012Validator.check_schema(profile)
    Draft202012Validator(profile).validate(declaration)
    bundle = tmp_path / "converted"
    convert_inspect_trials(*sources, bundle)
    schema = json.loads((root / "trial-outcomes-v1.schema.json").read_bytes())
    Draft202012Validator(schema).validate(json.loads((bundle / "outcomes.json").read_bytes()))


@pytest.mark.parametrize("task", ["fraud", "provenance"])
def test_duplicate_text_different_outcomes_remain_distinct(sources, tmp_path, task):
    from lurebench.schema import load_jsonl, save_jsonl
    dataset, _, log = sources
    records = load_jsonl(dataset)
    records[1].text = records[0].text
    save_jsonl(records, dataset)
    study = tmp_path / "duplicate-study"
    prepare_trials(dataset, study, task=task, name="synthetic/no-model-executed",
                   context="duplicate text reference", trials=3, threshold=0.5)
    plan = study / "plan.json"
    def mutate(value):
        declaration = value["eval"]["metadata"]["lurebench"]
        declaration.update(task=task, dataset_sha256=_sha(dataset.read_bytes()),
                           plan_sha256=_sha(plan.read_bytes()))
        value["metadata"]["lurebench"] = copy.deepcopy(declaration)
        for sample in value["samples"]:
            sample["input"] = records[0].text
        value["samples"][1]["scores"]["fraud_probability"]["value"] = 0.4
    change(log, mutate)
    bundle = tmp_path / "converted"
    convert_inspect_trials(dataset, plan, log, bundle)
    rows = json.loads((bundle / "outcomes.json").read_bytes())["outcomes"]
    assert rows[0]["text_sha256"] == rows[3]["text_sha256"]
    assert rows[0]["score"] == 0.8 and rows[3]["score"] == 0.4
    report = evaluate_trials(dataset, plan, bundle / "outcomes.json")
    assert report["study"]["unique_texts"] == 1
    assert report["task"] == task and report["attempts"]["planned_observations"] == 6
