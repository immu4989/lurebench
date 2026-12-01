"""Change review must never cancel new failures against recovered cases."""
import copy
import itertools
import json
import os
import socket
from pathlib import Path

import pytest
from test_regressions import records

from lurebench import regression_comparison as comparison
from lurebench.cli import main
from lurebench.predictions import prediction_template
from lurebench.regressions import prepare_regressions
from lurebench.schema import save_jsonl


def fixture(tmp_path, *, baseline=(.9, .1), candidate=(.1, .9), samples=None, threshold=.5):
    dataset = tmp_path / "cases.jsonl"
    samples = samples if samples is not None else records()
    save_jsonl(samples, dataset)
    paths = [dataset]
    for name, scores in (("baseline", baseline), ("candidate", candidate)):
        plan, predictions = tmp_path / (name + "-plan.json"), tmp_path / (name + "-predictions.json")
        prepare_regressions(dataset, plan, name=name, context="synthetic-not-performance", threshold=threshold)
        value = prediction_template(dataset, task="fraud", name=name, context="synthetic-not-performance")
        for row, score in zip(value["records"], scores, strict=True):
            row.update(score=score, status="abstained" if score is None else "scored")
        predictions.write_text(json.dumps(value))
        paths.extend((plan, predictions))
    return paths


def score(status, label):
    if status == "abstained":
        return None
    positive = label if status == "passed" else 1 - label
    return .9 if positive else .1


@pytest.mark.parametrize("before,after,label", list(itertools.product(comparison.STATUSES, comparison.STATUSES, (0, 1))))
def test_all_eighteen_class_and_status_transitions(tmp_path, before, after, label):
    sample = next(item for item in records() if item.label == label)
    paths = fixture(tmp_path, baseline=[score(before, label)], candidate=[score(after, label)], samples=[sample])
    result = comparison.compare_regressions(*paths)
    expected = {
        ("passed", "passed"): "retained", ("passed", "mismatch"): "regressed",
        ("passed", "abstained"): "regressed", ("mismatch", "passed"): "recovered",
        ("abstained", "passed"): "recovered", ("mismatch", "mismatch"): "unresolved",
        ("mismatch", "abstained"): "unresolved", ("abstained", "mismatch"): "unresolved",
        ("abstained", "abstained"): "unresolved",
    }[before, after]
    assert result["counts"] == {"cases": 1, "declared_lineage_components": 1,
                                **{name: int(name == expected) for name in comparison.CHANGES}}
    assert result["no_new_failures"] is (expected != "regressed")
    assert result["candidate_expectations_met"] is (after == "passed")
    assert result["transition_matrix"][before][after] == 1
    assert sum(sum(row.values()) for row in result["transition_matrix"].values()) == 1
    assert result["by_expected_class"]["fraud" if label else "benign"][expected] == 1
    assert result["by_expected_class"]["benign" if label else "fraud"]["cases"] == 0
    assert result["cases"][0]["change"] == expected
    assert result["cases"][0]["baseline"]["status"] == before
    assert result["cases"][0]["candidate"]["status"] == after


def test_equal_total_does_not_cancel_new_failure(tmp_path):
    paths = fixture(tmp_path, baseline=(.9, .9), candidate=(.1, .1))
    result = comparison.compare_regressions(*paths)
    assert result["baseline"]["counts"]["failed"] == result["candidate"]["counts"]["failed"] == 1
    assert result["counts"]["regressed"] == result["counts"]["recovered"] == 1
    assert result["no_new_failures"] is result["candidate_expectations_met"] is False
    assert result["by_expected_class"]["fraud"]["regressed"] == 1
    assert result["by_expected_class"]["benign"]["recovered"] == 1


def test_replay_is_readonly_private_and_avoids_model_and_network(tmp_path, monkeypatch):
    import lurebench.detectors
    paths = fixture(tmp_path)
    def forbidden(*args, **kwargs):
        pytest.fail("model or network used")
    monkeypatch.setattr(lurebench.detectors, "get_detector", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    report = tmp_path / "review.json"
    result = comparison.write_regression_comparison(*paths, report)
    snapshots = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in [*paths, report]}
    verified = comparison.verify_regression_comparison(*paths, report)
    assert verified["matches_replay"] and not verified["candidate_expectations_met"]
    assert snapshots == {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in snapshots}
    assert result["cases"][0]["id"] == "negative"
    assert "Synthetic account demand" not in report.read_text() and str(tmp_path) not in report.read_text()
    assert not {"accuracy", "p_value", "confidence", "deployment_approved"}.intersection(result)
    if os.name == "posix":
        assert report.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        comparison.write_regression_comparison(*paths, report)
    assert report.read_bytes() == snapshots[report][0]


def test_identical_run_can_have_unresolved_failures(tmp_path):
    paths = fixture(tmp_path, baseline=(None, .9))
    result = comparison.compare_regressions(*paths[:3], *paths[1:3])
    assert result["no_new_failures"] and not result["candidate_expectations_met"]
    assert result["counts"]["unresolved"] == 2
    assert result["transition_matrix"]["abstained"]["abstained"] == 1


def test_threshold_changes_reject_instead_of_conflating_causes(tmp_path):
    paths = fixture(tmp_path)
    value = json.loads(paths[3].read_text())
    value["threshold"] = .6
    paths[3].write_text(json.dumps(value))
    with pytest.raises(ValueError, match="same declared threshold"):
        comparison.compare_regressions(*paths)


@pytest.mark.parametrize("position", [1, 2, 3, 4])
def test_different_source_commitment_cannot_join_by_id_alone(tmp_path, position):
    paths = fixture(tmp_path)
    value = json.loads(paths[position].read_text())
    value["dataset_sha256"] = "f" * 64
    paths[position].write_text(json.dumps(value))
    with pytest.raises(ValueError):
        comparison.compare_regressions(*paths)


@pytest.mark.parametrize("position", [2, 4])
@pytest.mark.parametrize("change", ["missing", "duplicate", "pending", "error", "nonfinite"])
def test_either_invalid_run_prevents_partial_report(tmp_path, position, change):
    paths = fixture(tmp_path)
    value = json.loads(paths[position].read_text())
    if change == "missing":
        value["records"].pop()
    elif change == "duplicate":
        value["records"].append(copy.deepcopy(value["records"][0]))
    elif change == "nonfinite":
        value["records"][0]["score"] = float("nan")
    else:
        value["records"][0].update(score=None, status=change)
    paths[position].write_text(json.dumps(value))
    output = tmp_path / "report.json"
    with pytest.raises(ValueError):
        comparison.write_regression_comparison(*paths, output)
    assert not output.exists()


@pytest.mark.parametrize("field", ["counts", "cases", "limitations", "sources", "baseline",
                                   "candidate", "transition_matrix", "no_new_failures", "extra",
                                   "by_expected_class", "threshold", "purpose", "schema",
                                   "candidate_expectations_met"])
def test_altered_report_never_replays(tmp_path, field):
    paths = fixture(tmp_path)
    report = tmp_path / "review.json"
    result = comparison.write_regression_comparison(*paths, report)
    result[field] = "altered"
    report.write_text(json.dumps(result))
    assert not comparison.verify_regression_comparison(*paths, report)["matches_replay"]


@pytest.mark.parametrize("position", range(5))
def test_mutable_sources_reject_after_private_snapshot(tmp_path, monkeypatch, position):
    paths = fixture(tmp_path)
    real = comparison.evaluate_regressions
    staged_paths = []
    def mutate(*args):
        staged_paths.extend(args)
        paths[position].write_bytes(b"changed")
        return real(*args)
    monkeypatch.setattr(comparison, "evaluate_regressions", mutate)
    output = tmp_path / "report.json"
    with pytest.raises(ValueError, match="changed during reconstruction"):
        comparison.write_regression_comparison(*paths, output)
    assert not output.exists()
    assert all(not path.exists() for path in staged_paths)


def test_input_size_bound_and_symlinks(tmp_path, monkeypatch):
    paths = fixture(tmp_path)
    alias = tmp_path / "alias"
    alias.symlink_to(paths[0])
    with pytest.raises(ValueError):
        comparison.compare_regressions(alias, *paths[1:])
    monkeypatch.setattr(comparison, "MAX_ARTIFACT_BYTES", 16)
    with pytest.raises(ValueError):
        comparison.compare_regressions(*paths)


@pytest.mark.parametrize("scores,code", [((.9, .1), 0), ((.1, .9), 1), ((None, None), 1)])
def test_cli_preserves_candidate_failures_even_when_replay_matches(tmp_path, capsys, scores, code):
    paths = fixture(tmp_path, candidate=scores)
    args = [arg for pair in zip(("--dataset", "--baseline-plan", "--baseline-predictions",
                                "--candidate-plan", "--candidate-predictions"), map(str, paths), strict=True) for arg in pair]
    output = tmp_path / "report.json"
    assert main(["compare-regressions", *args, "--out", str(output)]) == code
    assert json.loads(capsys.readouterr().out)["candidate_expectations_met"] is (code == 0)
    assert main(["verify-regression-comparison", *args, "--report", str(output)]) == code
    assert json.loads(capsys.readouterr().out)["matches_replay"] is True
    output.write_bytes(b"{}")
    assert main(["verify-regression-comparison", *args, "--report", str(output)]) == 2
    capsys.readouterr()
    paths[2].write_text("private-content-sentinel")
    assert main(["compare-regressions", *args, "--out", str(output)]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "private-content-sentinel" not in captured.err
    assert str(tmp_path) not in captured.err
    assert output.read_bytes() == b"{}"


def test_schema_reference_accepts_actual_report(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    value = comparison.compare_regressions(*fixture(tmp_path))
    schema = json.loads((Path(__file__).parents[1] / "spec/regression-comparison-v1.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(value)
    value["cases"][0]["expected_label"] = True
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(value)


def test_tutorial_exposes_net_improvement_with_new_failure(tmp_path):
    from scripts.run_regression_demo import run_demo
    output = tmp_path / "tutorial"
    run_demo(output)
    change = json.loads((output / "comparison.json").read_text())
    assert change["baseline"]["counts"]["passed"] == 4
    assert change["candidate"]["counts"]["passed"] == 5
    assert not change["no_new_failures"] and not change["candidate_expectations_met"]
    assert change["counts"]["recovered"] == 2
    assert change["by_expected_class"]["benign"]["regressed"] == 1


@pytest.mark.parametrize("threshold", [0., .5, 1.])
def test_threshold_equality_and_all_abstention_accounting(tmp_path, threshold):
    paths = fixture(tmp_path, baseline=(threshold, threshold), candidate=(None, None), threshold=threshold)
    result = comparison.compare_regressions(*paths)
    assert result["counts"]["regressed"] == result["counts"]["unresolved"] == 1
    assert result["transition_matrix"]["passed"]["abstained"] == 1
    assert result["transition_matrix"]["mismatch"]["abstained"] == 1


def test_related_cases_retain_lineage_disclosure(tmp_path):
    samples = records()
    samples[0].meta["family_id"] = samples[1].meta["family_id"]
    result = comparison.compare_regressions(*fixture(tmp_path, samples=samples))
    assert result["counts"]["cases"] == 2 and result["counts"]["declared_lineage_components"] == 1


def test_report_mutation_during_replay_rejects(tmp_path, monkeypatch):
    paths = fixture(tmp_path)
    report = tmp_path / "report.json"
    comparison.write_regression_comparison(*paths, report)
    real = comparison.compare_regressions
    def mutate(*args):
        report.write_bytes(b"{}")
        return real(*args)
    monkeypatch.setattr(comparison, "compare_regressions", mutate)
    with pytest.raises(ValueError, match="report changed"):
        comparison.verify_regression_comparison(*paths, report)
