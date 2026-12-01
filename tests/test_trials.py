"""Repeated trials retain the declared grid, nondecisions and missing work."""
import copy
import hashlib
import itertools
import json
import os

import pytest

from lurebench import trials
from lurebench.cli import main
from lurebench.schema import Lure, save_jsonl


def setup(tmp_path, *, duplicate_text=False, task="fraud"):
    dataset = tmp_path / "data.jsonl"
    records = [
        Lure(id=f"case-{index}", text=f"Private synthetic text {0 if duplicate_text and index == 1 else index}",
             label=int(index < 2), source="ai" if index % 2 == 0 else "human",
             typology="phishing" if index < 2 else "benign")
        for index in range(4)
    ]
    save_jsonl(records, dataset)
    directory = tmp_path / "study"
    trials.prepare_trials(dataset, directory, task=task, name="synthetic-detector",
                          context="reviewed-configuration", trials=3, threshold=0.5)
    return dataset, directory / "plan.json", directory / "outcomes.json"


def fill(path, *, task="fraud"):
    value = json.loads(path.read_bytes())
    pattern = [["C", "C", "C"], ["C", "W", "E"], ["C", "A", "P"], ["W", "W", "W"]]
    for row in value["outcomes"]:
        index = int(row["id"].split("-")[1])
        truth = int(index < 2) if task == "fraud" else int(index % 2 == 0)
        state = pattern[index][row["trial"] - 1]
        row["status"] = {"C": "scored", "W": "scored", "E": "error",
                         "A": "abstained", "P": "pending"}[state]
        if state in ("C", "W"):
            predicted = truth if state == "C" else 1 - truth
            row["score"] = 0.9 if predicted else 0.1
        row["error_code"] = "timeout" if state == "E" else None
    path.write_text(json.dumps(value))
    return value


def test_template_is_complete_private_pending_and_label_free(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    value = json.loads(outcomes.read_bytes())
    assert len(value["outcomes"]) == 12
    assert value["plan_sha256"] == hashlib.sha256(plan.read_bytes()).hexdigest()
    assert json.loads(plan.read_bytes())["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    assert {(row["id"], row["trial"]) for row in value["outcomes"]} == {
        (f"case-{i}", trial) for i in range(4) for trial in range(1, 4)
    }
    assert all(row["status"] == "pending" and row["score"] is None
               and row["error_code"] is None for row in value["outcomes"])
    assert b"Private synthetic text" not in outcomes.read_bytes()
    assert b'"label"' not in outcomes.read_bytes()
    if os.name == "posix":
        assert plan.parent.stat().st_mode & 0o777 == 0o700
        assert plan.stat().st_mode & 0o777 == outcomes.stat().st_mode & 0o777 == 0o600
    result = trials.evaluate_trials(dataset, plan, outcomes)
    assert result["state"] == "incomplete"
    assert result["attempts"]["answered_only_accuracy"]["value"] is None
    assert result["attempts"]["outcomes"] == {
        "scored": 0, "abstained": 0, "error": 0, "pending": 12,
    }
    assert result["case_reliability"]["all_trials_correct_response"]["lower"] == 0
    assert result["case_reliability"]["all_trials_correct_response"]["upper"] == 1


def test_mixed_outcomes_preserve_denominators_and_known_failures(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    fill(outcomes)
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert report["state"] == "incomplete"
    attempts = report["attempts"]
    assert attempts["outcomes"] == {"scored": 9, "abstained": 1, "error": 1, "pending": 1}
    assert attempts["errors"] == {"timeout": 1, "invalid_output": 0, "unavailable": 0, "other": 0}
    assert attempts["confusion"] == {"tp": 4, "fn": 1, "tn": 1, "fp": 3}
    assert attempts["planned_observations"] == 12
    assert attempts["correct_response_fraction"] == {"numerator": 5, "denominator": 12, "value": 5 / 12}
    assert attempts["answered_only_accuracy"] == {"numerator": 5, "denominator": 9, "value": 5 / 9}
    expected = {
        "all_trials_correct_response": (1, 1, 4),
        "all_trials_scored": (2, 2, 4),
        "any_wrong_response": (2, 3, 4),
        "any_no_decision": (2, 2, 4),
        "decision_flip": (1, 2, 4),
        "positive_cases_with_any_negative_response": (1, 1, 2),
        "negative_cases_with_any_positive_response": (1, 2, 2),
    }
    for name, (lo, hi, n) in expected.items():
        assert report["case_reliability"][name] == {
            "lower_count": lo, "upper_count": hi, "denominator": n, "lower": lo / n, "upper": hi / n,
        }
    for status in trials.STATUSES:
        assert sum(row["outcomes"][status] for row in report["per_trial"]) == attempts["outcomes"][status]
    assert "Private synthetic text" not in json.dumps(report)
    assert "case-0" not in json.dumps(report)
    assert str(tmp_path) not in json.dumps(report)
    assert report["limitations"] == trials.LIMITATIONS


@pytest.mark.parametrize("length", [2, 3, 4])
def test_pending_bounds_match_exhaustive_completion_reference(length):
    # Independent truth-table oracle; do not reuse the implementation's formulas.
    def predicates(completed):
        return {
            "all_trials_correct_response": all(state == "C" for state in completed),
            "all_trials_scored": all(state in ("C", "W") for state in completed),
            "any_wrong_response": "W" in completed,
            "any_no_decision": any(state in ("A", "E") for state in completed),
            "decision_flip": "C" in completed and "W" in completed,
        }
    for states in itertools.product("CWAEP", repeat=length):
        possibilities = []
        for replacement in itertools.product("CWAE", repeat=states.count("P")):
            source = iter(replacement)
            completed = [next(source) if state == "P" else state for state in states]
            possibilities.append(predicates(completed))
        result = trials._case_bounds(
            states.count("C"), states.count("W"), states.count("A") + states.count("E"), states.count("P"),
        )
        for name, pair in result.items():
            assert pair == (min(row[name] for row in possibilities), max(row[name] for row in possibilities))


def test_duplicate_text_and_repeated_scores_are_not_cached_or_averaged(tmp_path):
    dataset, plan, outcomes = setup(tmp_path, duplicate_text=True)
    value = fill(outcomes)
    first = value["outcomes"][0]
    same_text = value["outcomes"][3]
    assert first["text_sha256"] == same_text["text_sha256"]
    same_text["score"] = 0.1  # Same text, different explicitly declared observation.
    outcomes.write_text(json.dumps(value))
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert report["study"]["records"] == 4
    assert report["study"]["unique_texts"] == 3
    assert report["attempts"]["outcomes"]["scored"] == 9
    assert report["attempts"]["confusion"]["fn"] == 2


def test_provenance_uses_authorship_not_fraud_labels(tmp_path):
    dataset, plan, outcomes = setup(tmp_path, task="provenance")
    fill(outcomes, task="provenance")
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert report["task"] == "provenance"
    assert report["attempts"]["confusion"] == {"tp": 4, "fn": 0, "tn": 1, "fp": 4}
    assert report["case_reliability"]["positive_cases_with_any_negative_response"]["upper_count"] == 1


PLAN_MUTATIONS = [
    lambda p: p.update(schema=True),
    lambda p: p.update(task="safety"),
    lambda p: p.update(dataset_sha256="0" * 64),
    lambda p: p.update(records=True),
    lambda p: p.update(records=3),
    lambda p: p.update(trials=True),
    lambda p: p.update(trials=1),
    lambda p: p.update(trials=101),
    lambda p: p.update(trials="3"),
    lambda p: p.update(threshold=True),
    lambda p: p.update(threshold=float("nan")),
    lambda p: p.update(threshold=1.1),
    lambda p: p.update(detector={"name": "x"}),
    lambda p: p["detector"].update(context=""),
    lambda p: p["detector"].update(name="private\nsecret"),
    lambda p: p.update(private_extra="secret"),
]


@pytest.mark.parametrize("mutate", PLAN_MUTATIONS)
def test_invalid_plans_reject_before_report(tmp_path, mutate):
    dataset, plan, outcomes = setup(tmp_path)
    value = json.loads(plan.read_bytes())
    mutate(value)
    plan.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        trials.write_trial_report(dataset, plan, outcomes, tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


ROW_MUTATIONS = [
    lambda o: o.update(schema=True),
    lambda o: o.update(plan_sha256="0" * 64),
    lambda o: o.update(outcomes=[]),
    lambda o: o["outcomes"].pop(),
    lambda o: o["outcomes"].append(copy.deepcopy(o["outcomes"][0])),
    lambda o: o["outcomes"].__setitem__(1, copy.deepcopy(o["outcomes"][0])),
    lambda o: o["outcomes"][0].update(id="unknown"),
    lambda o: o["outcomes"][0].update(id=[]),
    lambda o: o["outcomes"][0].update(trial=True),
    lambda o: o["outcomes"][0].update(trial=1.0),
    lambda o: o["outcomes"][0].update(trial=0),
    lambda o: o["outcomes"][0].update(trial=4),
    lambda o: o["outcomes"][0].update(text_sha256="0" * 64),
    lambda o: o["outcomes"][0].update(status="timeout"),
    lambda o: o["outcomes"][0].update(status=[]),
    lambda o: o["outcomes"][0].update(status="scored"),
    lambda o: o["outcomes"][0].update(score=0.9),
    lambda o: o["outcomes"][0].update(status="scored", score=True),
    lambda o: o["outcomes"][0].update(status="scored", score="0.9"),
    lambda o: o["outcomes"][0].update(status="scored", score=float("inf")),
    lambda o: o["outcomes"][0].update(status="scored", score=-0.1),
    lambda o: o["outcomes"][0].update(status="error"),
    lambda o: o["outcomes"][0].update(status="error", error_code="private error message"),
    lambda o: o["outcomes"][0].update(status="error", error_code=[]),
    lambda o: o["outcomes"][0].update(error_code="timeout"),
    lambda o: o["outcomes"][0].update(private_extra="secret"),
]


@pytest.mark.parametrize("mutate", ROW_MUTATIONS)
def test_invalid_outcome_grids_reject_without_partial_report(tmp_path, mutate):
    dataset, plan, outcomes = setup(tmp_path)
    value = json.loads(outcomes.read_bytes())
    mutate(value)
    outcomes.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        trials.write_trial_report(dataset, plan, outcomes, tmp_path / "absent.json")
    assert not (tmp_path / "absent.json").exists()


def test_replay_is_byte_exact_read_only_and_can_reproduce_incomplete_results(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    fill(outcomes)
    report = tmp_path / "report.json"
    trials.write_trial_report(dataset, plan, outcomes, report)
    paths = (dataset, plan, outcomes, report)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
    verification = trials.verify_trial_report(dataset, plan, outcomes, report)
    assert verification["matches_replay"]
    assert verification["replayed_state"] == "incomplete"
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
    value = json.loads(report.read_bytes())
    value["study"]["records"] = True
    report.write_text(json.dumps(value))
    assert not trials.verify_trial_report(dataset, plan, outcomes, report)["matches_replay"]


def test_reordered_rows_preserve_metrics_but_change_source_binding(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    value = fill(outcomes)
    first = trials.evaluate_trials(dataset, plan, outcomes)
    value["outcomes"].reverse()
    outcomes.write_text(json.dumps(value))
    second = trials.evaluate_trials(dataset, plan, outcomes)
    assert first["sources"] != second["sources"]
    for key in ("attempts", "per_trial", "case_reliability"):
        assert first[key] == second[key]


def test_threshold_equality_and_empty_class_denominators(tmp_path):
    dataset = tmp_path / "data.jsonl"
    save_jsonl([Lure("one", "Synthetic fraud", 1, "human", "phishing")], dataset)
    study = tmp_path / "study"
    trials.prepare_trials(dataset, study, task="fraud", name="test", context="test",
                          trials=2, threshold=0.5)
    path = study / "outcomes.json"
    value = json.loads(path.read_bytes())
    for row in value["outcomes"]:
        row.update(status="scored", score=0.5)
    path.write_text(json.dumps(value))
    report = trials.evaluate_trials(dataset, study / "plan.json", path)
    assert report["state"] == "completed"
    assert report["attempts"]["confusion"] == {"tp": 2, "fp": 0, "tn": 0, "fn": 0}
    assert report["case_reliability"]["all_trials_correct_response"]["lower"] == 1
    assert report["case_reliability"]["negative_cases_with_any_positive_response"] == {
        "lower_count": 0, "upper_count": 0, "denominator": 0, "lower": None, "upper": None,
    }


def test_outputs_are_not_overwritten(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    before = plan.read_bytes(), outcomes.read_bytes()
    with pytest.raises(FileExistsError):
        trials.prepare_trials(dataset, plan.parent, task="fraud", name="test", context="test",
                              trials=2, threshold=0.5)
    assert before == (plan.read_bytes(), outcomes.read_bytes())
    report = tmp_path / "retained.json"
    report.write_text("retained")
    with pytest.raises(FileExistsError):
        trials.write_trial_report(dataset, plan, outcomes, report)
    assert report.read_text() == "retained"


def test_grid_budget_rejects_before_output(tmp_path, monkeypatch):
    dataset, _, _ = setup(tmp_path)
    monkeypatch.setattr(trials, "MAX_OBSERVATIONS", 4)
    with pytest.raises(ValueError):
        trials.prepare_trials(dataset, tmp_path / "absent", task="fraud",
                              name="test", context="test", trials=2, threshold=0.5)
    assert not (tmp_path / "absent").exists()


def test_cli_distinguishes_missing_work_errors_and_reproduction(tmp_path, capsys):
    dataset, plan, outcomes = setup(tmp_path)
    value = fill(outcomes)
    report = tmp_path / "incomplete.json"
    args = ["--dataset", str(dataset), "--plan", str(plan), "--outcomes", str(outcomes)]
    assert main(["evaluate-trials", *args, "--out", str(report)]) == 1
    assert main(["verify-trials", *args, "--report", str(report)]) == 0
    for row in value["outcomes"]:
        if row["status"] == "pending":
            row.update(status="scored", score=0.1)
    outcomes.write_text(json.dumps(value))
    errors = tmp_path / "errors.json"
    assert main(["evaluate-trials", *args, "--out", str(errors)]) == 1
    assert json.loads(errors.read_bytes())["state"] == "completed_with_errors"
    for row in value["outcomes"]:
        if row["status"] == "error":
            row.update(status="abstained", error_code=None)
    outcomes.write_text(json.dumps(value))
    completed = tmp_path / "completed.json"
    assert main(["evaluate-trials", *args, "--out", str(completed)]) == 0
    assert main(["verify-trials", *args, "--report", str(report)]) == 1
    outcomes.write_text('{"private-secret":0,"private-secret":1}')
    assert main(["evaluate-trials", *args, "--out", str(completed)]) == 2
    assert "private-secret" not in capsys.readouterr().err


def test_preparation_hashes_each_message_once_not_once_per_trial(tmp_path, monkeypatch):
    dataset, _, _ = setup(tmp_path)
    original, texts = trials._sha, []
    def count(raw):
        if raw.startswith(b"Private synthetic text"):
            texts.append(raw)
        return original(raw)
    monkeypatch.setattr(trials, "_sha", count)
    trials.prepare_trials(dataset, tmp_path / "many-trials", task="fraud",
                          name="test", context="test", trials=100, threshold=0.5)
    assert len(texts) == 4


@pytest.mark.parametrize("filename", ["plan.json", "outcomes.json"])
@pytest.mark.parametrize("payload", [
    b'{"private-secret":0,"private-secret":1}', b'{"x":1e999}', b'\xff',
    b'[' * 200, b'{"x":"\\ud800"}',
])
def test_strict_json_failures_do_not_echo_private_keys(tmp_path, filename, payload):
    dataset, plan, outcomes = setup(tmp_path)
    (plan.parent / filename).write_bytes(payload)
    with pytest.raises(ValueError) as exc:
        trials.evaluate_trials(dataset, plan, outcomes)
    assert "private-secret" not in str(exc.value)


@pytest.mark.parametrize("filename", ["plan.json", "outcomes.json"])
def test_oversized_evidence_rejects_before_decode(tmp_path, monkeypatch, filename):
    dataset, plan, outcomes = setup(tmp_path)
    key = "MAX_PLAN_BYTES" if filename == "plan.json" else "MAX_OUTCOMES_BYTES"
    monkeypatch.setattr(trials, key, 16)
    if filename == "plan.json":
        def forbidden(*args, **kwargs):
            raise AssertionError("oversized plan must not reach JSON parsing")
        monkeypatch.setattr(trials, "_decode", forbidden)
    with pytest.raises(ValueError):
        trials.evaluate_trials(dataset, plan, outcomes)


@pytest.mark.parametrize("filename", ["plan.json", "outcomes.json"])
def test_evidence_symlinks_reject(tmp_path, filename):
    dataset, plan, outcomes = setup(tmp_path)
    link = tmp_path / "link.json"
    link.symlink_to(plan.parent / filename)
    with pytest.raises(ValueError):
        trials.evaluate_trials(dataset, link if filename == "plan.json" else plan,
                               link if filename == "outcomes.json" else outcomes)


def test_changed_dataset_bytes_invalidate_the_plan(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    with dataset.open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError, match="dataset bytes"):
        trials.evaluate_trials(dataset, plan, outcomes)


def test_all_error_trials_are_not_perfect_or_undefined_as_zero(tmp_path):
    dataset, plan, outcomes = setup(tmp_path)
    value = json.loads(outcomes.read_bytes())
    for row in value["outcomes"]:
        row.update(status="error", error_code="unavailable")
    outcomes.write_text(json.dumps(value))
    report = trials.evaluate_trials(dataset, plan, outcomes)
    assert report["state"] == "completed_with_errors"
    assert report["attempts"]["answered_only_accuracy"]["value"] is None
    assert report["attempts"]["correct_response_fraction"]["value"] == 0
    assert report["case_reliability"]["all_trials_correct_response"]["upper"] == 0
    assert report["case_reliability"]["any_no_decision"]["lower"] == 1
    assert report["case_reliability"]["any_wrong_response"]["upper"] == 0
    assert report["attempts"]["errors"]["unavailable"] == 12


def test_prepare_cli_and_report_permissions(tmp_path, capsys):
    dataset, _, _ = setup(tmp_path)
    output = tmp_path / "cli-study"
    assert main([
        "prepare-trials", "--dataset", str(dataset), "--task", "fraud",
        "--detector-name", "synthetic", "--context", "reviewed", "--trials", "2",
        "--threshold", "0.5", "--out", str(output),
    ]) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["scheduled_observations"] == 8 and prepared["state"] == "pending"
    report = tmp_path / "report.json"
    trials.write_trial_report(dataset, output / "plan.json", output / "outcomes.json", report)
    if os.name == "posix":
        assert report.stat().st_mode & 0o777 == 0o600


def test_all_published_trial_schemas_accept_generated_evidence(tmp_path):
    from pathlib import Path

    import jsonschema

    dataset, plan, outcomes = setup(tmp_path)
    spec = Path(__file__).parents[1] / "spec"
    for name in ("plan", "outcomes", "report"):
        schema = json.loads((spec / f"trial-{name}-v1.schema.json").read_bytes())
        jsonschema.Draft202012Validator.check_schema(schema)
        if name == "plan":
            value = json.loads(plan.read_bytes())
        elif name == "outcomes":
            value = json.loads(outcomes.read_bytes())
        else:
            value = trials.evaluate_trials(dataset, plan, outcomes)
        jsonschema.validate(value, schema)
    fill(outcomes)
    jsonschema.validate(json.loads(outcomes.read_bytes()),
                        json.loads((spec / "trial-outcomes-v1.schema.json").read_bytes()))
    jsonschema.validate(trials.evaluate_trials(dataset, plan, outcomes),
                        json.loads((spec / "trial-report-v1.schema.json").read_bytes()))


def test_synthetic_demo_retains_failures_and_original_pending_template(tmp_path):
    import importlib.util
    from pathlib import Path

    script = Path(__file__).parents[1] / "scripts/run_trial_demo.py"
    spec = importlib.util.spec_from_file_location("run_trial_demo", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "demo"
    summary = module.run(output)
    assert summary["synthetic"] is True
    assert summary["state"] == "completed_with_errors"
    assert summary["outcomes"] == {"scored": 10, "abstained": 1, "error": 1, "pending": 0}
    pending = json.loads((output / summary["pending_template"]).read_bytes())
    assert all(row["status"] == "pending" for row in pending["outcomes"])
    assert trials.verify_trial_report(
        output / summary["dataset"], output / summary["plan"],
        output / summary["observed_outcomes"], output / summary["report"],
    )["matches_replay"]
    before = {str(p.relative_to(output)): p.read_bytes() for p in output.rglob("*") if p.is_file()}
    with pytest.raises(FileExistsError):
        module.run(output)
    assert before == {str(p.relative_to(output)): p.read_bytes() for p in output.rglob("*") if p.is_file()}
