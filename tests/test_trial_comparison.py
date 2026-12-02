"""Repeated-trial change review must preserve case changes and unresolved evidence."""
import itertools
import json
import os
from pathlib import Path

import pytest

from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_comparison import (
    FEATURES,
    _features,
    compare_trials,
    verify_trial_comparison,
    write_trial_comparison,
)
from lurebench.trials import prepare_trials


def fill(path, pattern):
    value = json.loads(path.read_bytes())
    for row, item in zip(value["outcomes"], pattern, strict=True):
        numeric = isinstance(item, float)
        row.update(status="scored" if numeric else item, score=item if numeric else None,
                   error_code="other" if item == "error" else None)
    path.write_bytes(_json_bytes(value))


@pytest.fixture
def sources(tmp_path):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl([Lure("positive", "Synthetic positive", 1, "ai", "phishing"),
                Lure("negative", "Synthetic negative", 0, "human", "benign")], dataset)
    for name in ("baseline", "candidate"):
        prepare_trials(dataset, tmp_path / name, task="fraud", name=name,
                       context=f"synthetic {name}", trials=2, threshold=.5)
    result = (dataset, tmp_path / "baseline/plan.json", tmp_path / "baseline/outcomes.json",
              tmp_path / "candidate/plan.json", tmp_path / "candidate/outcomes.json")
    fill(result[2], (1., 1., 1., 1.))
    fill(result[4], (0., 0., 0., 0.))
    return result


def test_equal_accuracy_does_not_cancel_new_case_failures(sources, tmp_path):
    report = write_trial_comparison(*sources, tmp_path / "comparison.json")
    assert report["baseline"]["attempts"]["answered_only_accuracy"]["value"] == .5
    assert report["candidate"]["attempts"]["answered_only_accuracy"]["value"] == .5
    assert report["case_changes"]["lost_all_trials_correct"] == 1
    assert report["case_changes"]["gained_all_trials_correct"] == 1
    assert report["case_changes"]["new_any_wrong_response"] == 1
    assert report["case_changes"]["removed_any_wrong_response"] == 1
    assert report["by_expected_class"]["positive"]["new_any_wrong_response"] == 1
    assert report["by_expected_class"]["negative"]["removed_any_wrong_response"] == 1
    assert report["cases"][0]["baseline"]["correct"] == 2
    assert report["cases"][0]["candidate"]["wrong"] == 2
    assert not any(key in report for key in ("p_value", "winner", "no_new_failures", "safe_to_deploy"))
    assert verify_trial_comparison(*sources, tmp_path / "comparison.json")["matches_replay"]
    if os.name == "posix":
        assert (tmp_path / "comparison.json").stat().st_mode & 0o777 == 0o600
    assert "Synthetic positive" not in json.dumps(report)
    assert str(tmp_path) not in json.dumps(report)


@pytest.mark.parametrize("left,right", list(itertools.product(("absent", "present", "unresolved"), repeat=2)))
def test_all_nine_case_pattern_transitions_are_retained(sources, left, right):
    pattern = {"present": (1., 1.), "absent": (0., 0.), "unresolved": ("pending", "pending")}
    fill(sources[2], (*pattern[left], 0., 0.))
    fill(sources[4], (*pattern[right], 0., 0.))
    report = compare_trials(*sources)
    matrix = report["pattern_transitions"]["all_trials_correct_response"]
    expected = {a: {b: 0 for b in pattern} for a in pattern}
    expected[left][right] += 1
    expected["present"]["present"] += 1
    assert matrix == expected
    assert report["state"] == ("incomplete" if "unresolved" in (left, right) else "completed")


def test_case_feature_states_match_exhaustive_pending_completions():
    def observed(sequence):
        return {"all_trials_correct_response": all(x == "correct" for x in sequence),
                "all_trials_scored": all(x in ("correct", "wrong") for x in sequence),
                "any_wrong_response": "wrong" in sequence,
                "any_no_decision": any(x in ("abstained", "error") for x in sequence),
                "decision_flip": "correct" in sequence and "wrong" in sequence}
    statuses = ("correct", "wrong", "abstained", "error", "pending")
    for pattern in itertools.product(statuses, repeat=3):
        counts = {name: pattern.count(name) for name in statuses}
        completed = []
        for replacements in itertools.product(statuses[:-1], repeat=counts["pending"]):
            pending = iter(replacements)
            completed.append(observed([next(pending) if x == "pending" else x for x in pattern]))
        expected = {key: "present" if all(row[key] for row in completed)
                    else "absent" if not any(row[key] for row in completed)
                    else "unresolved" for key in FEATURES}
        assert _features(counts) == expected


def test_errors_abstentions_and_pending_are_not_imputed(sources):
    fill(sources[2], (1., 1., 0., 0.))
    fill(sources[4], ("error", "abstained", "pending", "pending"))
    report = compare_trials(*sources)
    assert report["state"] == "incomplete"
    assert report["case_changes"]["new_any_no_decision"] == 1
    assert report["case_changes"]["new_any_wrong_response"] == 0
    assert report["case_changes"]["unresolved_pattern_comparison"] == 1
    assert report["candidate"]["attempts"]["answered_only_accuracy"]["value"] is None
    assert report["candidate"]["attempts"]["outcomes"] == {
        "scored": 0, "abstained": 1, "error": 1, "pending": 2}


def test_trial_order_is_not_assumed_paired_randomness(sources):
    fill(sources[4], (1., 0., 0., 1.))
    before = compare_trials(*sources)
    value = json.loads(sources[4].read_bytes())
    for row in value["outcomes"]:
        row["trial"] = 3 - row["trial"]
    value["outcomes"].reverse()
    sources[4].write_bytes(_json_bytes(value))
    after = compare_trials(*sources)
    assert before["cases"] == after["cases"]
    assert before["case_changes"] == after["case_changes"]
    assert before["pattern_transitions"] == after["pattern_transitions"]
    assert before["sources"] != after["sources"]


@pytest.mark.parametrize("field,value", [("task", "provenance"), ("threshold", .7), ("trials", 3)])
def test_mismatched_design_rejects(sources, tmp_path, field, value):
    candidate = tmp_path / "different"
    options = {"task": "fraud", "trials": 2, "threshold": .5}
    options[field] = value
    prepare_trials(sources[0], candidate, name="candidate", context="different", **options)
    with pytest.raises(ValueError, match="same"):
        write_trial_comparison(*sources[:3], candidate / "plan.json", candidate / "outcomes.json",
                               tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


@pytest.mark.parametrize("index", [1, 2, 3, 4])
@pytest.mark.parametrize("raw", [b'{}', b'{"x":0,"x":1}', b'{"x":NaN}', b'{"x":"\\ud800"}'])
def test_both_sides_use_strict_shared_admission(sources, tmp_path, index, raw):
    sources[index].write_bytes(raw)
    with pytest.raises(ValueError):
        write_trial_comparison(*sources, tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


@pytest.mark.parametrize("mutation", [
    lambda v: v["outcomes"].pop(),
    lambda v: v["outcomes"][1].update(trial=1),
    lambda v: v["outcomes"][0].update(score=True),
    lambda v: v["outcomes"][0].update(id="unknown"),
    lambda v: v["outcomes"][0].update(text_sha256="0" * 64),
    lambda v: v.update(plan_sha256="0" * 64),
])
def test_invalid_outcome_coordinates_cannot_enter_comparison(sources, mutation):
    value = json.loads(sources[4].read_bytes())
    mutation(value)
    sources[4].write_bytes(_json_bytes(value))
    with pytest.raises(ValueError):
        compare_trials(*sources)


def test_read_only_replay_and_create_only_output(sources, tmp_path):
    output = tmp_path / "comparison.json"
    write_trial_comparison(*sources, output)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (*sources, output)}
    assert verify_trial_comparison(*sources, output)["matches_replay"]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (*sources, output)}
    with pytest.raises(FileExistsError):
        write_trial_comparison(*sources, output)
    output.write_bytes(output.read_bytes() + b" ")
    changed = output.read_bytes(), output.stat().st_mtime_ns
    assert not verify_trial_comparison(*sources, output)["matches_replay"]
    assert changed == (output.read_bytes(), output.stat().st_mtime_ns)


def test_same_inputs_are_a_replay_not_a_new_experiment(sources):
    report = compare_trials(*sources[:3], *sources[1:3])
    assert all(count == 0 for count in report["case_changes"].values())
    assert report["baseline"] == report["candidate"]
    assert any("independent_attempts" in text for text in report["limitations"])


def test_changed_inputs_abort_before_output(sources, tmp_path, monkeypatch):
    import lurebench.trial_comparison as comparison
    original, calls = comparison._capture, 0
    def capture(paths):
        nonlocal calls
        calls += 1
        if calls == 2:
            sources[4].write_bytes(sources[4].read_bytes() + b" ")
        return original(paths)
    monkeypatch.setattr(comparison, "_capture", capture)
    with pytest.raises(ValueError, match="changed"):
        write_trial_comparison(*sources, tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


@pytest.mark.parametrize("index", range(5))
def test_symlink_sources_reject(sources, tmp_path, index):
    link = tmp_path / "link"
    link.symlink_to(sources[index])
    values = list(sources)
    values[index] = link
    with pytest.raises((ValueError, OSError)):
        compare_trials(*values)


def test_cli_exit_semantics_and_private_errors(sources, tmp_path, capsys):
    names = ("dataset", "baseline-plan", "baseline-outcomes", "candidate-plan", "candidate-outcomes")
    args = [part for name, path in zip(names, sources, strict=True) for part in (f"--{name}", str(path))]
    output = tmp_path / "comparison.json"
    assert main(["compare-trials", *args, "--out", str(output)]) == 0
    assert main(["verify-trial-comparison", *args, "--report", str(output)]) == 0
    fill(sources[4], ("error", "error", 0., 0.))
    assert main(["verify-trial-comparison", *args, "--report", str(output)]) == 1
    assert main(["compare-trials", *args, "--out", str(tmp_path / "errors.json")]) == 1
    sources[4].write_text('{"private-secret":0,"private-secret":1}')
    assert main(["compare-trials", *args, "--out", str(tmp_path / "absent.json")]) == 2
    assert "private-secret" not in capsys.readouterr().err


def test_schema_and_report_shape(sources):
    from jsonschema import Draft202012Validator
    schema = json.loads((Path(__file__).parents[1] / "spec/trial-comparison-v1.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(compare_trials(*sources))


@pytest.mark.parametrize("limit", ["MAX_DATASET_BYTES", "MAX_PLAN_BYTES", "MAX_OUTCOMES_BYTES", "MAX_REPORT_BYTES"])
def test_work_bounds_leave_no_new_report(sources, tmp_path, monkeypatch, limit):
    import lurebench.trial_comparison as comparison
    monkeypatch.setattr(comparison, limit, 1)
    with pytest.raises(ValueError):
        write_trial_comparison(*sources, tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


def test_report_mutation_during_replay_is_rejected(sources, tmp_path, monkeypatch):
    import lurebench.trial_comparison as comparison
    output = tmp_path / "comparison.json"
    write_trial_comparison(*sources, output)
    original = comparison.compare_trials
    def changed(*args):
        result = original(*args)
        output.write_bytes(b"{}")
        return result
    monkeypatch.setattr(comparison, "compare_trials", changed)
    with pytest.raises(ValueError, match="changed"):
        verify_trial_comparison(*sources, output)
    assert output.read_bytes() == b"{}"


def test_no_network_or_model_framework_is_used(sources, monkeypatch):
    import builtins
    import socket
    original = builtins.__import__
    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "inspect_ai", "openai", "anthropic"}:
            pytest.fail("comparison imported a model framework")
        return original(name, *args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail("comparison attempted network access")
    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert compare_trials(*sources)["state"] == "completed"


def test_real_synthetic_tutorial_is_reproducible_without_overwrite(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("trial_demo",
        Path(__file__).parents[1] / "scripts/run_trial_comparison_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "demo"
    summary = module.run(output)
    assert summary["synthetic"] is True
    assert summary["baseline_answered_accuracy"] == summary["candidate_answered_accuracy"] == .5
    assert summary["case_changes"]["new_any_wrong_response"] == 1
    original = (output / "comparison.json").read_bytes()
    with pytest.raises(FileExistsError):
        module.run(output)
    assert (output / "comparison.json").read_bytes() == original


@pytest.mark.parametrize("task,expected", [("fraud", [1, 0]), ("provenance", [0, 1])])
def test_task_polarity_and_duplicate_text_do_not_merge_cases(tmp_path, task, expected):
    dataset = tmp_path / "messages.jsonl"
    save_jsonl([Lure("first", "Same synthetic text", 1, "human", "phishing"),
                Lure("second", "Same synthetic text", 0, "ai", "benign")], dataset)
    paths = [dataset]
    for name, pattern in (("baseline", (1., 1., 1., 1.)), ("candidate", (0., 0., 0., 0.))):
        study = tmp_path / name
        prepare_trials(dataset, study, task=task, name=name, context="synthetic", trials=2, threshold=.5)
        fill(study / "outcomes.json", pattern)
        paths.extend([study / "plan.json", study / "outcomes.json"])
    report = compare_trials(*paths)
    assert report["study"]["unique_texts"] == 1 and report["study"]["records"] == 2
    assert [row["expected_label"] for row in report["cases"]] == expected
    assert report["case_changes"]["new_any_wrong_response"] == 1
    assert report["case_changes"]["removed_any_wrong_response"] == 1
