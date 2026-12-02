"""Operational partitions retain every case, missing attribute and trial slot."""
import copy
import hashlib
import itertools
import json
import os
import socket
from pathlib import Path

import pytest

from lurebench import trial_slices as slices
from lurebench import trials
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl


@pytest.fixture
def study(tmp_path):
    dataset = tmp_path / "private.jsonl"
    records = []
    for index, value in enumerate(("en", "es", None, {"private": "secret"}, "de", "missing")):
        record = Lure(f"private-{index}", "same private text", index % 2,
                      "ai" if index % 3 == 0 else "human", "phishing" if index % 2 else "benign").to_dict()
        record["meta"] = {"language": value} if value is not None else {}
        if index == 2:
            record.pop("language")  # The Lure default must not invent a declared attribute.
        records.append(record)
    dataset.write_bytes(b"// retained comment\r\n\n" + b"".join(_json_bytes(r) for r in records))
    root = tmp_path / "study"
    trials.prepare_trials(dataset, root, task="fraud", name="synthetic", context="no-model",
                          trials=2, threshold=0.5)
    plan, outcomes = root / "plan.json", root / "outcomes.json"
    declaration = tmp_path / "slices.json"
    slices.prepare_trial_slices(dataset, plan, declaration, field="meta.language",
                                values=["en", "es", "fr", "missing"])
    value = json.loads(outcomes.read_bytes())
    patterns = ("CC", "WW", "EP", "AC", "WC", "CC")
    for row in value["outcomes"]:
        index = int(row["id"].split("-")[1])
        state = patterns[index][row["trial"] - 1]
        row["status"] = {"C": "scored", "W": "scored", "E": "error", "A": "abstained", "P": "pending"}[state]
        if state in "CW":
            positive = index % 2 if state == "C" else 1 - index % 2
            row["score"] = 0.9 if positive else 0.1
        row["error_code"] = "timeout" if state == "E" else None
    outcomes.write_bytes(_json_bytes(value))
    return dataset, plan, declaration, outcomes


def group(report, kind, value=None):
    return next(row for row in report["groups"] if (row["kind"], row["value"]) == (kind, value))


def test_exhaustive_partition_and_empty_expected_group(study):
    report = slices.evaluate_trial_slices(*study)
    assert report["coverage"] == {"declared": 3, "missing": 1, "invalid": 1, "unlisted": 1,
                                  "all_records_in_declared_values": False, "empty_declared_values": 1}
    assert report["state"] == "incomplete"
    assert report["overall"] == trials.evaluate_trials(study[0], study[1], study[3])
    assert report["overall"]["attempts"]["outcomes"] == {"scored": 9, "error": 1, "abstained": 1, "pending": 1}
    assert report["overall"]["attempts"]["confusion"] == {"tp": 3, "tn": 3, "fp": 1, "fn": 2}
    assert report["overall"]["attempts"]["answered_only_accuracy"]["value"] == 2 / 3
    assert group(report, "declared", "en")["attempts"]["answered_only_accuracy"]["value"] == 1
    assert group(report, "declared", "es")["attempts"]["answered_only_accuracy"]["value"] == 0
    assert group(report, "missing")["attempts"]["outcomes"]["pending"] == 1
    assert group(report, "declared", "missing")["study"]["records"] == 1
    empty = group(report, "declared", "fr")
    assert empty["state"] == "no_records"
    assert empty["attempts"]["answered_only_accuracy"] == {"numerator": 0, "denominator": 0, "value": None}
    assert empty["case_reliability"]["all_trials_correct_response"]["lower"] is None
    # Distinct records sharing text remain distinct; unique texts are not additive.
    assert report["overall"]["study"]["unique_texts"] == 1
    assert sum(row["study"]["records"] for row in report["groups"]) == 6
    for metric in ("outcomes", "errors", "confusion"):
        for name, total in report["overall"]["attempts"][metric].items():
            assert sum(row["attempts"][metric][name] for row in report["groups"]) == total
    for metric, counts in report["overall"]["case_reliability"].items():
        for key in ("lower_count", "upper_count", "denominator"):
            assert sum(row["case_reliability"][metric][key] for row in report["groups"]) == counts[key]
    raw = _json_bytes(report)
    for private in (b"private-", b"same private text", b'"secret"', b'"de"'):
        assert private not in raw


def test_original_trial_report_bytes_remain_unchanged(study):
    # Independently captured from the previously verified wheel before the
    # statistics extraction, not derived from the new implementation at runtime.
    raw = _json_bytes(trials.evaluate_trials(study[0], study[1], study[3]))
    assert hashlib.sha256(raw).hexdigest() == "0b08f2950c27420c5af66fa2677fbb62f118243873e9a033b2104a5d595a4593"


def test_raw_absence_does_not_inherit_default_language(study, tmp_path):
    declaration = tmp_path / "language.json"
    slices.prepare_trial_slices(study[0], study[1], declaration, field="language", values=["en"])
    report = slices.evaluate_trial_slices(study[0], study[1], declaration, study[3])
    assert report["coverage"]["declared"] == 5
    assert report["coverage"]["missing"] == 1


@pytest.mark.parametrize("field", ["label", "text", "id", "meta", "meta.a.b", "meta.__class__", None, [], "META.language"])
def test_unsupported_selectors_fail_without_output(study, tmp_path, field):
    target = tmp_path / "new.json"
    with pytest.raises(ValueError):
        slices.prepare_trial_slices(study[0], study[1], target, field=field, values=["en"])
    assert not target.exists()


@pytest.mark.parametrize("values", [[], ["en", "en"], [True], [None], [{}], [""], ["\n"], ["x" * 257],
                                   ["\ud800"], [str(i) for i in range(33)], "en"])
def test_bad_categories_fail_without_output(study, tmp_path, values):
    target = tmp_path / "new.json"
    with pytest.raises(ValueError):
        slices.prepare_trial_slices(study[0], study[1], target, field="language", values=values)
    assert not target.exists()


@pytest.mark.parametrize("field", sorted(slices.FIELDS) + ["meta.language"])
def test_supported_fields_are_explicit_bounded_declarations(study, tmp_path, field):
    target = tmp_path / "new.json"
    slices.prepare_trial_slices(study[0], study[1], target, field=field, values=["en"])
    report = slices.evaluate_trial_slices(study[0], study[1], target, study[3])
    assert sum(row["study"]["records"] for row in report["groups"]) == 6


def test_exact_replay_is_read_only_and_detects_changed_report(study, tmp_path):
    target = tmp_path / "report.json"
    slices.write_trial_slices(*study, target)
    before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in (*study, target)}
    assert slices.verify_trial_slices(*study, target)["matches_replay"]
    assert before == {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in before}
    changed = json.loads(target.read_bytes())
    changed["coverage"]["declared"] = 6
    target.write_bytes(_json_bytes(changed))
    assert not slices.verify_trial_slices(*study, target)["matches_replay"]
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600
        assert study[2].stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("index", [0, 1, 2, 3])
def test_all_raw_source_bytes_are_bound(study, tmp_path, index):
    target = tmp_path / "report.json"
    slices.write_trial_slices(*study, target)
    study[index].write_bytes(study[index].read_bytes() + b"\n")
    if index < 2:
        with pytest.raises(ValueError):
            slices.verify_trial_slices(*study, target)
    else:
        assert not slices.verify_trial_slices(*study, target)["matches_replay"]


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "unknown", "bool_trial", "score_error"])
def test_slice_reporting_cannot_hide_invalid_grid(study, tmp_path, mutation):
    value = json.loads(study[3].read_bytes())
    if mutation == "missing":
        value["outcomes"].pop()
    elif mutation == "duplicate":
        value["outcomes"][1] = copy.deepcopy(value["outcomes"][0])
    elif mutation == "unknown":
        value["outcomes"][0]["id"] = "unknown"
    elif mutation == "bool_trial":
        value["outcomes"][0]["trial"] = True
    else:
        value["outcomes"][0]["status"] = "error"
    study[3].write_bytes(_json_bytes(value))
    target = tmp_path / "report.json"
    with pytest.raises(ValueError):
        slices.write_trial_slices(*study, target)
    assert not target.exists()


def test_refuse_changed_sources_before_publication(study, tmp_path, monkeypatch):
    original = slices._source

    def changing(raw):
        result = original(raw)
        study[3].write_bytes(study[3].read_bytes() + b" ")
        return result

    monkeypatch.setattr(slices, "_source", changing)
    target = tmp_path / "report.json"
    with pytest.raises(ValueError, match="changed"):
        slices.write_trial_slices(*study, target)
    assert not target.exists()


def test_no_model_network_or_implicit_outcome_reads_at_preparation(study, tmp_path, monkeypatch):
    from lurebench import detectors

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected model/network/outcome access")

    monkeypatch.setattr(detectors, "get_detector", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    slices.evaluate_trial_slices(*study)
    monkeypatch.setattr(slices, "evaluate_trials", forbidden)
    slices.prepare_trial_slices(study[0], study[1], tmp_path / "new.json", field="channel", values=["email"])


def test_existing_and_symlink_outputs_are_not_replaced(study, tmp_path):
    target = tmp_path / "existing.json"
    target.write_bytes(b"retain me")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    for output in (target, link):
        with pytest.raises((OSError, ValueError)):
            slices.write_trial_slices(*study, output)
    assert target.read_bytes() == b"retain me"
    assert link.is_symlink()


def test_cli_preserves_gap_and_replay_exit_codes(study, tmp_path, capsys):
    target = tmp_path / "report.json"
    args = ["--dataset", str(study[0]), "--plan", str(study[1]), "--slices", str(study[2]),
            "--outcomes", str(study[3])]
    assert main(["evaluate-trial-slices", *args, "--out", str(target)]) == 1
    capsys.readouterr()
    assert main(["verify-trial-slices", *args, "--report", str(target)]) == 0
    capsys.readouterr()
    target.write_bytes(target.read_bytes() + b" ")
    assert main(["verify-trial-slices", *args, "--report", str(target)]) == 1
    capsys.readouterr()
    study[2].write_bytes(b'{"private_secret":true}')
    assert main(["evaluate-trial-slices", *args, "--out", str(tmp_path / "new.json")]) == 2
    captured = capsys.readouterr()
    assert "private_secret" not in captured.out + captured.err
    assert "private-" not in captured.out + captured.err


def test_small_grid_case_bounds_match_exhaustive_completions(study, tmp_path):
    # Independently enumerate each completion of the two slots of one isolated
    # group. Pending cannot disappear or become an assumed correct response.
    value = json.loads(study[3].read_bytes())
    for states in itertools.product("CWAEP", repeat=2):
        for row, state in zip(value["outcomes"][:2], states, strict=True):
            row.update(status={"C": "scored", "W": "scored", "A": "abstained", "E": "error", "P": "pending"}[state],
                       score=0.1 if state == "C" else 0.9 if state == "W" else None,
                       error_code="timeout" if state == "E" else None)
        study[3].write_bytes(_json_bytes(value))
        report = slices.evaluate_trial_slices(*study)
        actual = group(report, "declared", "en")["case_reliability"]
        possibilities = []
        for replacement in itertools.product("CWAE", repeat=states.count("P")):
            iterator = iter(replacement)
            completed = [next(iterator) if state == "P" else state for state in states]
            possibilities.append({
                "all_trials_correct_response": all(state == "C" for state in completed),
                "any_wrong_response": "W" in completed,
                "decision_flip": "C" in completed and "W" in completed,
                "any_no_decision": any(state in "AE" for state in completed),
            })
        for metric in possibilities[0]:
            assert actual[metric]["lower_count"] == min(row[metric] for row in possibilities)
            assert actual[metric]["upper_count"] == max(row[metric] for row in possibilities)


def test_packaged_shapes_validate_empty_groups_and_reject_extra_fields(study):
    from jsonschema import Draft202012Validator

    root = Path(__file__).parents[1] / "spec"
    for name, value in (("plan", json.loads(study[2].read_bytes())),
                        ("report", slices.evaluate_trial_slices(*study))):
        schema = json.loads((root / f"trial-slice-{name}-v1.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        validator.validate(value)
        value["unexpected"] = True
        assert not validator.is_valid(value)


def test_provenance_uses_source_not_fraud_label(study, tmp_path):
    root = tmp_path / "provenance"
    trials.prepare_trials(study[0], root, task="provenance", name="synthetic", context="no-model",
                          trials=2, threshold=0.5)
    declaration = tmp_path / "provenance-slices.json"
    slices.prepare_trial_slices(study[0], root / "plan.json", declaration,
                                field="source", values=["ai", "human"])
    value = json.loads((root / "outcomes.json").read_bytes())
    for row in value["outcomes"]:
        row.update(status="scored", score=0.5)
    (root / "outcomes.json").write_bytes(_json_bytes(value))
    report = slices.evaluate_trial_slices(study[0], root / "plan.json", declaration, root / "outcomes.json")
    assert group(report, "declared", "ai")["attempts"]["confusion"] == {"tp": 4, "tn": 0, "fp": 0, "fn": 0}
    assert group(report, "declared", "human")["attempts"]["confusion"] == {"tp": 0, "tn": 0, "fp": 8, "fn": 0}
    assert report["coverage"]["all_records_in_declared_values"]


@pytest.mark.parametrize("attribute", ["MAX_PLAN_BYTES", "MAX_OUTCOMES_BYTES", "MAX_DATASET_BYTES", "MAX_REPORT_BYTES"])
def test_byte_limits_precede_publication(study, tmp_path, monkeypatch, attribute):
    monkeypatch.setattr(slices, attribute, 1)
    target = tmp_path / "new.json"
    with pytest.raises(ValueError):
        slices.write_trial_slices(*study, target)
    assert not target.exists()


@pytest.mark.parametrize("name,value", [("schema", "unknown"), ("dataset_sha256", "0" * 64),
                                       ("trial_plan_sha256", "0" * 64), ("values", ["en", "en"])])
def test_slice_declaration_must_bind_exact_sources(study, name, value):
    declaration = json.loads(study[2].read_bytes())
    declaration[name] = value
    study[2].write_bytes(_json_bytes(declaration))
    with pytest.raises(ValueError):
        slices.evaluate_trial_slices(*study)


def test_cli_zero_requires_completed_work_and_observed_declared_categories(study, tmp_path, capsys):
    declaration = tmp_path / "source-slices.json"
    assert main(["prepare-trial-slices", "--dataset", str(study[0]), "--plan", str(study[1]),
                 "--field", "source", "--value", "ai", "--value", "human", "--out", str(declaration)]) == 0
    capsys.readouterr()
    value = json.loads(study[3].read_bytes())
    for row in value["outcomes"]:
        row.update(status="scored", score=0.1, error_code=None)
    study[3].write_bytes(_json_bytes(value))
    args = ["evaluate-trial-slices", "--dataset", str(study[0]), "--plan", str(study[1]),
            "--outcomes", str(study[3])]
    assert main([*args, "--slices", str(declaration), "--out", str(tmp_path / "complete.json")]) == 0
    capsys.readouterr()
    assert main([*args, "--slices", str(study[2]), "--out", str(tmp_path / "gaps.json")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["state"] == "completed"  # Work complete, but metadata coverage still incomplete.


def test_maximum_trial_grid_and_declared_category_count(tmp_path):
    dataset = tmp_path / "large.jsonl"
    save_jsonl((Lure(f"c{i}", "Synthetic repeated body", i % 2, "human",
                    "phishing" if i % 2 else "benign", meta={"cohort": str(i % 32)})
                for i in range(500)), dataset)
    study = tmp_path / "study"
    trials.prepare_trials(dataset, study, task="fraud", name="synthetic", context="no-model",
                          trials=100, threshold=0.5)
    declaration = tmp_path / "slices.json"
    slices.prepare_trial_slices(dataset, study / "plan.json", declaration,
                                field="meta.cohort", values=[str(i) for i in range(32)])
    report = slices.evaluate_trial_slices(dataset, study / "plan.json", declaration, study / "outcomes.json")
    assert len(report["groups"]) == 35
    assert report["overall"]["attempts"]["outcomes"]["pending"] == 50000
    assert sum(row["attempts"]["outcomes"]["pending"] for row in report["groups"]) == 50000
    assert report["coverage"]["all_records_in_declared_values"]
    assert report["coverage"]["empty_declared_values"] == 0


def test_synthetic_demo_remains_explicitly_incomplete(tmp_path):
    from scripts.run_trial_slice_demo import run

    output = tmp_path / "demo"
    summary = run(output)
    assert summary["synthetic"] and summary["provider_calls"] == 0
    assert summary["state"] == "incomplete"
    assert summary["overall_answered_accuracy"] == 0.8
    assert summary["declared_groups"] == [
        {"value": "en", "records": 4, "answered_accuracy": 1.0},
        {"value": "es", "records": 1, "answered_accuracy": 0.0},
        {"value": "fr", "records": 0, "answered_accuracy": None},
    ]
