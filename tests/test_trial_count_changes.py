"""Frequency changes must survive equal averages and unchanged binary patterns."""
import copy
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path

import pytest

from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_comparison import (
    COUNT_DIRECTIONS,
    COUNT_METRICS,
    COUNT_SCHEMA,
    _count_changes,
    compare_trials,
    verify_trial_comparison,
    write_trial_comparison,
)
from lurebench.trials import prepare_trials

STATUSES = ("correct", "wrong", "abstained", "error", "pending")


def counts(sequence):
    return {name: sequence.count(name) for name in STATUSES}


def completions(sequence):
    for replacements in itertools.product(STATUSES[:-1], repeat=sequence.count("pending")):
        items = iter(replacements)
        yield [next(items) if value == "pending" else value for value in sequence]


def tally(sequence, metric):
    return (sum(value in ("abstained", "error") for value in sequence)
            if metric == "no_decision" else sequence.count(metric))


def test_all_two_trial_pairs_match_independent_completion_enumeration():
    # 625 partial-grid pairs. Enumerate all allowed terminal outcomes directly,
    # not the implementation's interval formula or a reused grading helper.
    patterns = list(itertools.product(STATUSES, repeat=2))
    for before, after in itertools.product(patterns, repeat=2):
        result = _count_changes(counts(before), counts(after))
        for metric in COUNT_METRICS:
            possibilities = {tally(right, metric) - tally(left, metric)
                             for left, right in itertools.product(completions(before), completions(after))}
            direction = ("increased" if all(n > 0 for n in possibilities) else
                         "decreased" if all(n < 0 for n in possibilities) else
                         "unchanged" if possibilities == {0} else "unresolved")
            assert result[metric] == {"lower": min(possibilities), "upper": max(possibilities),
                                      "direction": direction}
        reversed_result = _count_changes(counts(after), counts(before))
        for metric in COUNT_METRICS:
            assert result[metric]["lower"] == -reversed_result[metric]["upper"]
            assert result[metric]["upper"] == -reversed_result[metric]["lower"]


def demo(output, *, count_changes=True):
    spec = importlib.util.spec_from_file_location("frequency_demo",
        Path(__file__).parents[1] / "scripts/run_trial_comparison_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.run(output, count_changes=count_changes)


@pytest.fixture
def sources(tmp_path):
    output = tmp_path / "demo"
    demo(output)
    return (output / "messages.jsonl", output / "baseline/plan.json", output / "baseline-observed.json",
            output / "candidate/plan.json", output / "candidate-observed.json")


def test_unchanged_binary_patterns_cannot_hide_frequency_changes(sources):
    report = compare_trials(*sources, count_changes=True)
    assert report["schema"] == COUNT_SCHEMA
    assert report["baseline"]["attempts"]["answered_only_accuracy"]["value"] == .5
    assert report["candidate"]["attempts"]["answered_only_accuracy"]["value"] == .5
    assert set(report["case_changes"].values()) == {0}
    assert report["count_change_summary"]["wrong"] == {
        "increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0}
    assert report["cases"][0]["count_changes"]["wrong"] == {
        "lower": 2, "upper": 2, "direction": "increased"}
    assert report["cases"][1]["count_changes"]["wrong"] == {
        "lower": -2, "upper": -2, "direction": "decreased"}
    assert report["count_changes_by_expected_class"]["positive"]["directions"]["wrong"]["increased"] == 1
    assert report["count_changes_by_expected_class"]["negative"]["directions"]["wrong"]["decreased"] == 1
    for metric in COUNT_METRICS:
        assert sum(report["count_change_summary"][metric].values()) == 2
        for direction in COUNT_DIRECTIONS:
            assert report["count_change_summary"][metric][direction] == sum(
                group["directions"][metric][direction] for group in report["count_changes_by_expected_class"].values())
    assert not any(key in report for key in ("winner", "p_value", "safe_to_deploy"))


def replace_outcomes(path, pattern):
    value = json.loads(path.read_bytes())
    for row, outcome in zip(value["outcomes"], pattern, strict=True):
        row.update(status="scored" if isinstance(outcome, float) else outcome,
                   score=outcome if isinstance(outcome, float) else None,
                   error_code="other" if outcome == "error" else None)
    path.write_bytes(_json_bytes(value))


def test_pending_boundaries_and_no_decision_components_remain_distinct(sources):
    replace_outcomes(sources[2], (0., "pending", 1., 1., "error", 0., 0., 0.))
    replace_outcomes(sources[4], (0., 0., "pending", 1., "abstained", "abstained", 0., 0.))
    report = compare_trials(*sources, count_changes=True)
    positive, negative = (row["count_changes"] for row in report["cases"])
    assert positive["wrong"] == {"lower": 0, "upper": 2, "direction": "unresolved"}
    assert positive["correct"] == {"lower": -2, "upper": 0, "direction": "unresolved"}
    assert negative["error"] == {"lower": -1, "upper": -1, "direction": "decreased"}
    assert negative["abstained"] == {"lower": 2, "upper": 2, "direction": "increased"}
    assert negative["no_decision"] == {"lower": 1, "upper": 1, "direction": "increased"}
    assert report["state"] == "incomplete"


def test_missing_class_is_empty_not_evidence_of_no_harm(tmp_path):
    dataset = tmp_path / "dataset.jsonl"
    save_jsonl([Lure("only-ai", "Synthetic benign AI text", 0, "ai", "benign")], dataset)
    inputs = [dataset]
    for name, pattern in (("before", (1., 1.)), ("after", (0., 0.))):
        study = tmp_path / name
        prepare_trials(dataset, study, task="provenance", trials=2, name=name, context="test", threshold=.5)
        replace_outcomes(study / "outcomes.json", pattern)
        inputs.extend([study / "plan.json", study / "outcomes.json"])
    report = compare_trials(*inputs, count_changes=True)
    assert report["count_changes_by_expected_class"]["negative"]["cases"] == 0
    assert all(value == 0 for metric in report["count_changes_by_expected_class"]["negative"]["directions"].values()
               for value in metric.values())
    assert report["cases"][0]["expected_label"] == 1
    assert report["cases"][0]["count_changes"]["wrong"] == {"lower": 2, "upper": 2, "direction": "increased"}


def test_v1_tutorial_bytes_and_replay_remain_unchanged(tmp_path):
    output = tmp_path / "old"
    demo(output, count_changes=False)
    # Retained from the pushed v1 tutorial, before frequency changes were added.
    assert hashlib.sha256((output / "comparison.json").read_bytes()).hexdigest() == (
        "f943eccea8bcb903c3fa8b9601fd9b9732db4d1877f503c08012527f42530b29")


def test_both_schemas_validate_without_mutating_v1(sources):
    from jsonschema import Draft202012Validator
    for version in (1, 2):
        schema = json.loads((Path(__file__).parents[1] / f"spec/trial-comparison-v{version}.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        report = compare_trials(*sources, count_changes=version == 2)
        Draft202012Validator(schema).validate(report)
        assert ("count_change_summary" in report) == (version == 2)
        if version == 2:
            for bad in (True, 101, -101, "2"):
                forged = copy.deepcopy(report)
                forged["cases"][0]["count_changes"]["wrong"]["upper"] = bad
                assert list(Draft202012Validator(schema).iter_errors(forged))


@pytest.mark.parametrize("mutate", [
    lambda value: value["cases"][0]["count_changes"]["wrong"].update(lower=-1),
    lambda value: value["cases"][0]["count_changes"]["wrong"].update(direction="unchanged"),
    lambda value: value["count_change_summary"]["wrong"].update(increased=0),
    lambda value: value["count_changes_by_expected_class"]["positive"].update(cases=0),
    lambda value: value["limitations"].pop(),
    lambda value: value.update(schema="lurebench-trial-comparison-v1"),
])
def test_v2_read_only_replay_rejects_forged_counts_and_schema_downgrade(sources, tmp_path, mutate):
    path = tmp_path / "comparison.json"
    report = write_trial_comparison(*sources, path, count_changes=True)
    assert verify_trial_comparison(*sources, path)["matches_replay"]
    mutate(report)
    path.write_bytes(_json_bytes(report))
    before = path.read_bytes(), path.stat().st_mtime_ns
    assert not verify_trial_comparison(*sources, path)["matches_replay"]
    assert before == (path.read_bytes(), path.stat().st_mtime_ns)
    with pytest.raises(FileExistsError):
        write_trial_comparison(*sources, path, count_changes=True)


@pytest.mark.parametrize("raw", [b'{}', b'[]', b'{"schema":"unknown"}',
    b'{"schema":"lurebench-trial-comparison-v2","schema":"lurebench-trial-comparison-v1"}',
    b'{"schema":"lurebench-trial-comparison-v2","x":NaN}'])
def test_schema_dispatch_is_strict_bounded_json(sources, tmp_path, raw):
    path = tmp_path / "report.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        verify_trial_comparison(*sources, path)


@pytest.mark.parametrize("value", [1, 0, None, "yes"])
def test_nonboolean_version_selection_rejects_before_writing(sources, tmp_path, value):
    with pytest.raises(ValueError, match="boolean"):
        write_trial_comparison(*sources, tmp_path / "absent.json", count_changes=value)
    assert not (tmp_path / "absent.json").exists()


def test_cli_v2_selection_and_replay_preserve_accounting_not_pass_semantics(sources, tmp_path, capsys):
    names = ("dataset", "baseline-plan", "baseline-outcomes", "candidate-plan", "candidate-outcomes")
    args = [part for name, path in zip(names, sources, strict=True) for part in (f"--{name}", str(path))]
    report = tmp_path / "report.json"
    assert main(["compare-trials", *args, "--count-changes", "--out", str(report)]) == 0
    assert json.loads(capsys.readouterr().out)["count_change_summary"]["wrong"]["increased"] == 1
    assert main(["verify-trial-comparison", *args, "--report", str(report)]) == 0
    replace_outcomes(sources[4], ("pending",) * 8)
    pending = tmp_path / "pending.json"
    assert main(["compare-trials", *args, "--count-changes", "--out", str(pending)]) == 1
    assert main(["verify-trial-comparison", *args, "--report", str(pending)]) == 0
    assert main(["verify-trial-comparison", *args, "--report", str(report)]) == 1


def test_count_bounds_do_not_claim_joint_extremes_or_trial_pairing(sources):
    replace_outcomes(sources[4], ("pending",) * 8)
    original = compare_trials(*sources, count_changes=True)
    value = json.loads(sources[2].read_bytes())
    for row in value["outcomes"]:
        row["trial"] = 5 - row["trial"]
    value["outcomes"].reverse()
    sources[2].write_bytes(_json_bytes(value))
    after = compare_trials(*sources, count_changes=True)
    assert original["cases"] == after["cases"]
    assert original["count_change_summary"] == after["count_change_summary"]
    assert original["sources"] != after["sources"]
    assert any("not_jointly_attainable" in line for line in after["limitations"])


def test_maximum_trial_count_endpoints_and_definite_change_with_pending(tmp_path):
    dataset = tmp_path / "cases.jsonl"
    save_jsonl([Lure("positive", "Synthetic positive", 1, "ai", "phishing")], dataset)
    sources = [dataset]
    for name, pattern in (("baseline", (1.,) * 99 + ("pending",)), ("candidate", (0.,) * 100)):
        study = tmp_path / name
        prepare_trials(dataset, study, task="fraud", trials=100, name=name, context="synthetic", threshold=.5)
        replace_outcomes(study / "outcomes.json", pattern)
        sources.extend([study / "plan.json", study / "outcomes.json"])
    report = compare_trials(*sources, count_changes=True)
    assert report["state"] == "incomplete"
    assert report["cases"][0]["count_changes"]["wrong"] == {
        "lower": 99, "upper": 100, "direction": "increased"}
    assert report["cases"][0]["count_changes"]["correct"] == {
        "lower": -100, "upper": -99, "direction": "decreased"}


@pytest.mark.parametrize("limit", ["MAX_DATASET_BYTES", "MAX_PLAN_BYTES", "MAX_OUTCOMES_BYTES", "MAX_REPORT_BYTES"])
def test_v2_preserves_input_output_work_limits(sources, tmp_path, monkeypatch, limit):
    import lurebench.trial_comparison as comparison
    monkeypatch.setattr(comparison, limit, 1)
    path = tmp_path / "absent.json"
    with pytest.raises(ValueError):
        write_trial_comparison(*sources, path, count_changes=True)
    assert not path.exists()


def test_v2_does_not_import_model_frameworks_or_use_network(sources, monkeypatch):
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
    assert compare_trials(*sources, count_changes=True)["schema"] == COUNT_SCHEMA
