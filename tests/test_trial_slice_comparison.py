"""Group improvements cannot conceal worsened cases or changed study definitions."""
import copy
import hashlib
import json
import os
import socket
from pathlib import Path

import pytest

from lurebench import trial_slice_comparison as comparison
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_comparison import compare_trials
from lurebench.trial_slices import prepare_trial_slices
from lurebench.trials import prepare_trials


def fill(path, patterns):
    payload = json.loads(path.read_bytes())
    for row in payload["outcomes"]:
        index = int(row["id"].split("-")[1])
        truth = 1 - index % 2
        state = patterns[index][row["trial"] - 1]
        positive = truth if state == "C" else 1 - truth
        row.update(status={"C": "scored", "W": "scored", "A": "abstained", "E": "error", "P": "pending"}[state],
                   score=(0.9 if positive else 0.1) if state in "CW" else None,
                   error_code="timeout" if state == "E" else None)
    path.write_bytes(_json_bytes(payload))


@pytest.fixture
def sources(tmp_path):
    dataset = tmp_path / "private.jsonl"
    records = []
    for index, region in enumerate(("A", "A", "B", "B", None, {"secret": "private-value"}, "unlisted-private")):
        label = 1 - index % 2
        records.append(Lure(f"private-{index}", "same private body", label, "ai" if label else "human",
                            "phishing" if label else "benign", meta={"region": region}))
    save_jsonl(records, dataset)
    paths = [dataset]
    for name, patterns in (("baseline", ("CCCC", "WWWW", "WWWW", "WWWW", "EAPC", "CCCC", "WWWW")),
                           ("candidate", ("WWWW", "CCCC", "CCCC", "CCCC", "CCPC", "WWWW", "EEEE"))):
        study = tmp_path / name
        prepare_trials(dataset, study, task="fraud", name=name, context="synthetic-no-model", trials=4, threshold=0.5)
        slices = tmp_path / f"{name}-slices.json"
        prepare_trial_slices(dataset, study / "plan.json", slices, field="meta.region", values=["A", "B", "absent"])
        fill(study / "outcomes.json", patterns)
        paths.extend([study / "plan.json", study / "outcomes.json", slices])
    return tuple(paths)


def group(report, kind, value=None):
    return next(item for item in report["groups"] if (item["kind"], item["value"]) == (kind, value))


def test_improved_pool_and_unchanged_group_mean_preserve_worsened_cases(sources):
    report = comparison.compare_trial_slices(*sources)
    assert report["state"] == "incomplete"
    assert report["overall"]["baseline"]["attempts"]["answered_only_accuracy"]["value"] == 9 / 25
    assert report["overall"]["candidate"]["attempts"]["answered_only_accuracy"]["value"] == 15 / 23
    region = group(report, "declared", "A")
    assert region["baseline"]["attempts"]["answered_only_accuracy"]["value"] == 0.5
    assert region["candidate"]["attempts"]["answered_only_accuracy"]["value"] == 0.5
    assert region["case_changes"]["new_any_wrong_response"] == 1
    assert region["case_changes"]["removed_any_wrong_response"] == 1
    assert region["count_change_summary"]["wrong"] == {"increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0}
    assert region["count_changes_by_expected_class"]["positive"]["directions"]["wrong"]["increased"] == 1
    assert region["count_changes_by_expected_class"]["negative"]["directions"]["wrong"]["decreased"] == 1
    assert group(report, "invalid")["case_changes"]["new_any_wrong_response"] == 1
    assert group(report, "unlisted")["count_change_summary"]["error"]["increased"] == 1
    assert group(report, "missing")["count_change_summary"]["wrong"]["unresolved"] == 1
    assert report["coverage"] == {"declared": 4, "missing": 1, "invalid": 1, "unlisted": 1,
                                  "all_records_in_declared_values": False, "empty_declared_values": 1}
    empty = group(report, "declared", "absent")
    assert empty["state"] == "no_records"
    assert empty["baseline"]["attempts"]["answered_only_accuracy"]["value"] is None
    assert empty["candidate"]["case_reliability"]["any_wrong_response"]["lower"] is None
    assert all(not count for values in empty["count_change_summary"].values() for count in values.values())
    raw = _json_bytes(report)
    for private in (b"private-", b"same private body", b"private-value", b"unlisted-private", b'"id"', b'"winner"'):
        assert private not in raw


def test_every_group_change_partitions_the_full_case_comparison(sources):
    report = comparison.compare_trial_slices(*sources)
    expected = compare_trials(sources[0], sources[1], sources[2], sources[4], sources[5], count_changes=True)
    assert report["overall"] == {key: expected[key] for key in report["overall"]}
    assert sum(item["study"]["records"] for item in report["groups"]) == expected["study"]["records"]
    for change, count in expected["case_changes"].items():
        assert sum(item["case_changes"][change] for item in report["groups"]) == count
    for metric, directions in expected["count_change_summary"].items():
        for direction, count in directions.items():
            assert sum(item["count_change_summary"][metric][direction] for item in report["groups"]) == count
    for feature, matrix in expected["pattern_transitions"].items():
        for before, transitions in matrix.items():
            for after, count in transitions.items():
                assert sum(item["pattern_transitions"][feature][before][after] for item in report["groups"]) == count
    for label, totals in expected["by_expected_class"].items():
        for change, count in totals.items():
            assert sum(item["by_expected_class"][label][change] for item in report["groups"]) == count


@pytest.mark.parametrize("field,values", [("source", ["ai", "human"]), ("meta.region", ["B", "A", "absent"]),
                                       ("meta.region", ["A", "B"]), ("meta.region", ["A", "B", "extra"])])
def test_changed_partition_rejects_instead_of_intersecting(sources, tmp_path, field, values):
    declaration = json.loads(sources[6].read_bytes())
    declaration.update(field=field, values=values)
    sources[6].write_bytes(_json_bytes(declaration))
    output = tmp_path / "comparison.json"
    with pytest.raises(ValueError, match="same ordered declared partition"):
        comparison.write_trial_slice_comparison(*sources, output)
    assert not output.exists()


@pytest.mark.parametrize("attribute,value", [("task", "provenance"), ("threshold", 0.7), ("trials", 2)])
def test_individually_valid_but_different_trials_are_not_compared(sources, attribute, value):
    plan = json.loads(sources[4].read_bytes())
    plan[attribute] = value
    raw = _json_bytes(plan)
    sources[4].write_bytes(raw)
    outcomes = json.loads(sources[5].read_bytes())
    outcomes["plan_sha256"] = hashlib.sha256(raw).hexdigest()
    if attribute == "trials":
        outcomes["outcomes"] = [row for row in outcomes["outcomes"] if row["trial"] <= value]
    sources[5].write_bytes(_json_bytes(outcomes))
    slices = json.loads(sources[6].read_bytes())
    slices["trial_plan_sha256"] = hashlib.sha256(raw).hexdigest()
    sources[6].write_bytes(_json_bytes(slices))
    with pytest.raises(ValueError, match="same"):
        comparison.compare_trial_slices(*sources)


@pytest.mark.parametrize("index", range(7))
def test_every_source_is_raw_byte_bound(sources, tmp_path, index):
    report = tmp_path / "report.json"
    comparison.write_trial_slice_comparison(*sources, report)
    sources[index].write_bytes(sources[index].read_bytes() + b"\n")
    if index in (0, 1, 4):
        with pytest.raises(ValueError):
            comparison.verify_trial_slice_comparison(*sources, report)
    else:
        assert not comparison.verify_trial_slice_comparison(*sources, report)["matches_replay"]


@pytest.mark.parametrize("mutation", ["count", "coverage", "direction", "drop_group", "state", "extra"])
def test_read_only_replay_rejects_forged_summaries(sources, tmp_path, mutation):
    target = tmp_path / "report.json"
    report = comparison.write_trial_slice_comparison(*sources, target)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in (*sources, target)}
    assert comparison.verify_trial_slice_comparison(*sources, target)["matches_replay"]
    assert before == {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in before}
    if mutation == "count":
        report["groups"][0]["case_changes"]["new_any_wrong_response"] = 0
    elif mutation == "coverage":
        report["coverage"]["all_records_in_declared_values"] = True
    elif mutation == "direction":
        report["groups"][0]["count_change_summary"]["wrong"]["increased"] = 0
    elif mutation == "drop_group":
        report["groups"].pop()
    elif mutation == "state":
        report["state"] = "completed"
    else:
        report["extra"] = True
    target.write_bytes(_json_bytes(report))
    assert not comparison.verify_trial_slice_comparison(*sources, target)["matches_replay"]
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("index,mutation", [(2, "missing"), (5, "duplicate"), (2, "bool_trial"), (5, "score_error")])
def test_invalid_outcomes_cannot_disappear_in_grouping(sources, index, mutation):
    payload = json.loads(sources[index].read_bytes())
    if mutation == "missing":
        payload["outcomes"].pop()
    elif mutation == "duplicate":
        payload["outcomes"][1] = copy.deepcopy(payload["outcomes"][0])
    elif mutation == "bool_trial":
        payload["outcomes"][0]["trial"] = True
    else:
        payload["outcomes"][0]["status"] = "error"
    sources[index].write_bytes(_json_bytes(payload))
    with pytest.raises(ValueError):
        comparison.compare_trial_slices(*sources)


def test_capture_changes_reject_before_publication(sources, tmp_path, monkeypatch):
    original = comparison.compare_trials

    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        sources[5].write_bytes(sources[5].read_bytes() + b" ")
        return result

    monkeypatch.setattr(comparison, "compare_trials", changed)
    target = tmp_path / "report.json"
    with pytest.raises(ValueError, match="changed"):
        comparison.write_trial_slice_comparison(*sources, target)
    assert not target.exists()


def test_no_provider_or_network_execution(sources, monkeypatch):
    from lurebench import detectors

    def forbidden(*args, **kwargs):
        pytest.fail("comparison used model/network")

    monkeypatch.setattr(detectors, "get_detector", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    comparison.compare_trial_slices(*sources)


@pytest.mark.parametrize("limit", ["MAX_PLAN_BYTES", "MAX_OUTCOMES_BYTES", "MAX_DATASET_BYTES", "MAX_REPORT_BYTES"])
def test_all_byte_limits_precede_publication(sources, tmp_path, monkeypatch, limit):
    monkeypatch.setattr(comparison, limit, 1)
    target = tmp_path / "report.json"
    with pytest.raises(ValueError):
        comparison.write_trial_slice_comparison(*sources, target)
    assert not target.exists()


def test_cli_gap_mismatch_invalid_and_exact_replay_exits(sources, tmp_path, capsys):
    args = [part for key, path in zip(comparison.SOURCE_NAMES, sources, strict=True)
            for part in ("--" + key.replace("_", "-"), str(path))]
    target = tmp_path / "report.json"
    assert main(["compare-trial-slices", *args, "--out", str(target)]) == 1
    capsys.readouterr()
    assert main(["verify-trial-slice-comparison", *args, "--report", str(target)]) == 0
    capsys.readouterr()
    target.write_bytes(target.read_bytes() + b" ")
    assert main(["verify-trial-slice-comparison", *args, "--report", str(target)]) == 1
    capsys.readouterr()
    sources[6].write_bytes(b'{"private-marker":true}')
    assert main(["compare-trial-slices", *args, "--out", str(tmp_path / "new.json")]) == 2
    captured = capsys.readouterr()
    assert "private-marker" not in captured.out + captured.err


def test_existing_outputs_and_symlinks_are_retained(sources, tmp_path):
    target = tmp_path / "report.json"
    target.write_bytes(b"retain")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    for output in (target, link):
        with pytest.raises((OSError, ValueError)):
            comparison.write_trial_slice_comparison(*sources, output)
    assert target.read_bytes() == b"retain" and link.is_symlink()


def test_packaged_shape_covers_empty_groups_and_rejects_extra_claims(sources):
    from jsonschema import Draft202012Validator

    schema = json.loads((Path(__file__).parents[1] / "spec/trial-slice-comparison-v1.schema.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    report = comparison.compare_trial_slices(*sources)
    validator.validate(report)
    report["groups"][0]["safe_to_deploy"] = True
    assert not validator.is_valid(report)


def test_synthetic_demo_preserves_opposing_changes_and_coverage(tmp_path):
    from scripts.run_trial_slice_comparison_demo import run

    summary = run(tmp_path / "demo")
    assert summary["synthetic"] and summary["provider_calls"] == 0
    assert summary["baseline_answered_accuracy"] == 0.25
    assert summary["candidate_answered_accuracy"] == 0.75
    assert summary["state"] == "incomplete"
    assert summary["group_a_case_changes"]["new_any_wrong_response"] == 1
    assert summary["group_a_case_changes"]["removed_any_wrong_response"] == 1
    assert summary["group_a_wrong_count_directions"] == {
        "increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0,
    }
    assert summary["coverage"]["missing"] == 1 and summary["coverage"]["empty_declared_values"] == 1


def test_reversing_runs_reverses_directions_without_resolving_unknowns(sources):
    forward = comparison.compare_trial_slices(*sources)
    backward = comparison.compare_trial_slices(sources[0], *sources[4:], *sources[1:4])
    reverse = {"increased": "decreased", "decreased": "increased", "unchanged": "unchanged", "unresolved": "unresolved"}
    for left, right in zip(forward["groups"], backward["groups"], strict=True):
        assert left["baseline"] == right["candidate"]
        for metric, values in left["count_change_summary"].items():
            for direction, count in values.items():
                assert right["count_change_summary"][metric][reverse[direction]] == count
        for feature, matrix in left["pattern_transitions"].items():
            for before, transitions in matrix.items():
                for after, count in transitions.items():
                    assert right["pattern_transitions"][feature][after][before] == count


def test_completed_fully_covered_comparison_is_not_an_improvement_gate(sources, tmp_path, capsys):
    for outcomes_index, slices_index in ((2, 3), (5, 6)):
        value = json.loads(sources[outcomes_index].read_bytes())
        for row in value["outcomes"]:
            row.update(status="scored", score=0.9, error_code=None)
        sources[outcomes_index].write_bytes(_json_bytes(value))
        declaration = json.loads(sources[slices_index].read_bytes())
        declaration.update(field="source", values=["ai", "human"])
        sources[slices_index].write_bytes(_json_bytes(declaration))
    args = [part for name, path in zip(comparison.SOURCE_NAMES, sources, strict=True)
            for part in ("--" + name.replace("_", "-"), str(path))]
    assert main(["compare-trial-slices", *args, "--out", str(tmp_path / "report.json")]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage"]["all_records_in_declared_values"]
    assert report["overall"]["baseline"]["attempts"]["confusion"]["fp"] > 0
    assert report["overall"]["candidate"]["attempts"]["confusion"]["fp"] > 0


@pytest.mark.parametrize("index", range(7))
def test_symlink_sources_are_not_admitted(sources, tmp_path, index):
    link = tmp_path / "source-link"
    link.symlink_to(sources[index])
    replacement = list(sources)
    replacement[index] = link
    with pytest.raises(ValueError):
        comparison.compare_trial_slices(*replacement)


def test_provenance_comparison_uses_its_own_positive_class(tmp_path):
    dataset = tmp_path / "data.jsonl"
    save_jsonl([Lure("private-0", "Synthetic AI-authored benign text", 0, "ai", "benign", meta={"group": "A"})], dataset)
    sources = [dataset]
    for name, score in (("baseline", 0.1), ("candidate", 0.5)):
        root = tmp_path / name
        prepare_trials(dataset, root, task="provenance", name=name, context="test", trials=2, threshold=0.5)
        declaration = tmp_path / f"{name}-slices.json"
        prepare_trial_slices(dataset, root / "plan.json", declaration, field="meta.group", values=["A"])
        outcomes = json.loads((root / "outcomes.json").read_bytes())
        for row in outcomes["outcomes"]:
            row.update(status="scored", score=score)
        (root / "outcomes.json").write_bytes(_json_bytes(outcomes))
        sources.extend([root / "plan.json", root / "outcomes.json", declaration])
    report = comparison.compare_trial_slices(*sources)
    selected = group(report, "declared", "A")
    assert selected["count_changes_by_expected_class"]["positive"]["cases"] == 1
    assert selected["count_changes_by_expected_class"]["negative"]["cases"] == 0
    assert selected["count_change_summary"]["wrong"]["decreased"] == 1
    assert selected["baseline"]["attempts"]["confusion"]["fn"] == 2
    assert selected["candidate"]["attempts"]["confusion"]["tp"] == 2


def test_maximum_same_case_grids_retain_all_pending_groups(tmp_path):
    dataset = tmp_path / "large.jsonl"
    save_jsonl((Lure(f"c{i}", "Synthetic repeated body", i % 2, "human",
                    "phishing" if i % 2 else "benign", meta={"group": str(i % 32)})
                for i in range(500)), dataset)
    sources = [dataset]
    for name in ("baseline", "candidate"):
        root = tmp_path / name
        prepare_trials(dataset, root, task="fraud", name=name, context="test", trials=100, threshold=0.5)
        declaration = tmp_path / f"{name}-slices.json"
        prepare_trial_slices(dataset, root / "plan.json", declaration, field="meta.group", values=[str(i) for i in range(32)])
        sources.extend([root / "plan.json", root / "outcomes.json", declaration])
    report = comparison.compare_trial_slices(*sources)
    assert len(report["groups"]) == 35
    for side in ("baseline", "candidate"):
        assert report["overall"][side]["attempts"]["outcomes"]["pending"] == 50000
        assert sum(row[side]["attempts"]["outcomes"]["pending"] for row in report["groups"]) == 50000
    assert report["overall"]["count_change_summary"]["wrong"]["unresolved"] == 500
    assert report["coverage"]["empty_declared_values"] == 0
