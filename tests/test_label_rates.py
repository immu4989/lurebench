"""Real six-source rate orchestration, replay, privacy, and CLI contracts.

All records and reviewer judgments are synthetic. Expected rates are literal,
hand-calculated counts over scheduled slots, not calls to the rate calculator.
"""

import builtins
import hashlib
import json
import os
import socket

import pytest

from lurebench import label_rates as rates
from lurebench import label_sensitivity as sensitivity
from lurebench.cli import main
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

SOURCE_NAMES = (
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
    "candidate_outcomes", "evidence",
)
METRIC_NAMES = (
    "false_positive_response", "false_negative_response", "benign_no_decision",
    "fraud_no_decision",
)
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
JUDGMENTS = (
    ("benign", "benign"), ("fraud", "fraud"), ("benign", "fraud"),
    ("uncertain", "fraud"), ("unreviewed", "uncertain"),
)


def _encoded(value):
    # Independent spelling of the existing canonical JSON-plus-newline format.
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def _read(path):
    return json.loads(path.read_bytes())


def _write(path, value):
    path.write_bytes(_encoded(value))


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _snapshot(paths):
    return {path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode)
            for path in paths}


def _args(paths):
    return [part for name, path in zip(SOURCE_NAMES, paths, strict=True)
            for part in ("--" + name.replace("_", "-"), str(path))]


def _make_sources(tmp_path, records, judgments, baseline, candidate, *, task="fraud"):
    """Prepare genuine plans and grids, then record synthetic outcomes offline."""
    dataset = tmp_path / "private-synthetic-dataset.jsonl"
    save_jsonl(records, dataset)
    paths = [dataset]
    for name, patterns in (("baseline", baseline), ("candidate", candidate)):
        study = tmp_path / name
        prepare_trials(dataset, study, task=task, name=name,
                       context="synthetic-no-model-execution", trials=len(patterns[0]),
                       threshold=.7)
        outcomes = study / "outcomes.json"
        document = _read(outcomes)
        by_id = dict(zip((record.id for record in records), patterns, strict=True))
        for row in document["outcomes"]:
            value = by_id[row["id"]][row["trial"] - 1]
            scored = type(value) in (int, float)
            row.update(status="scored" if scored else value, score=value if scored else None,
                       error_code="timeout" if value == "error" else None)
        _write(outcomes, document)
        paths.extend((study / "plan.json", outcomes))
    evidence = tmp_path / "private-synthetic-evidence.json"
    _write(evidence, {
        "schema": "lurebench-label-evidence-v1", "task": "fraud",
        "policy": "two-reviewer-agreement-v1", "dataset_sha256": _sha(dataset),
        "reviewers": ["private-reviewer-alpha", "private-reviewer-beta"],
        "rubric": "synthetic-rubric-v1",
        "records": [
            {"id": record.id, "text_sha256": hashlib.sha256(record.text.encode()).hexdigest(),
             "judgments": list(pair)}
            for record, pair in zip(records, judgments, strict=True)
        ],
    })
    return (*paths, evidence)


@pytest.fixture
def sources(tmp_path):
    # Agreements intentionally contradict the original labels. Equal bodies with
    # distinct IDs are separate cases; every nonresponse status is represented.
    records = [
        Lure("agreed-benign", "PRIVATE_SHARED_BODY", 1, "ai", "phishing"),
        Lure("agreed-fraud", "PRIVATE_SHARED_BODY", 0, "human", "benign"),
        Lure("disputed", "PRIVATE_DISPUTED_BODY", 1, "human", "phishing"),
        Lure("uncertain", "PRIVATE_UNCERTAIN_BODY", 0, "ai", "benign"),
        Lure("unreviewed", "PRIVATE_UNREVIEWED_BODY", 1, "human", "phishing"),
    ]
    return _make_sources(tmp_path, records, JUDGMENTS, (
        (.7, .699, "abstained", "pending"),
        (.1, .1, "error", "pending"),
        (.1, .1, .1, .1),
        (.7, .1, "error", "pending"),
        ("abstained", "error", "pending", "pending"),
    ), (
        (.1, .1, "error", "pending"),
        (.7, .7, "abstained", "pending"),
        (.7, .7, .7, .7),
        (.7, .1, "abstained", "pending"),
        ("error", "abstained", "pending", "pending"),
    ))


def _endpoint(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator}


def _bounds(lower, upper, direction):
    return {"lower": lower, "upper": upper, "direction": direction}


def _expected_analysis():
    # Required benign contributes -1 positive; optional contributions are 4,0,0.
    # Required fraud contributes -2 negative; optional contributions are -4,0,0.
    # All observed no-decision differences are zero. Pending counts are 1,1,0,1,2.
    return {
        "schema": "lurebench-label-rates-analysis-v1", "records": 5,
        "trials_per_record": 4, "total_observations_per_system": 20,
        "denominator_policy": "all_scheduled_slots_in_nonempty_reference_class",
        "metrics": {
            "false_positive_response": {
                "reference_label": 0, "outcome": "positive",
                "class_records": {"required": 1, "optional": 3, "excluded": 1},
                "class_presence": "always_present", "original": _endpoint(2, 8),
                "observed": _bounds(_endpoint(-1, 4), _endpoint(3, 8), "unresolved"),
                "completion": _bounds(_endpoint(-2, 4), _endpoint(4, 8), "unresolved"),
            },
            "false_negative_response": {
                "reference_label": 1, "outcome": "negative",
                "class_records": {"required": 1, "optional": 3, "excluded": 1},
                "class_presence": "always_present", "original": _endpoint(-3, 12),
                "observed": _bounds(_endpoint(-6, 8), _endpoint(-2, 12), "decreased"),
                "completion": _bounds(_endpoint(-7, 8), _endpoint(2, 12), "unresolved"),
            },
            "benign_no_decision": {
                "reference_label": 0, "outcome": "no_decision",
                "class_records": {"required": 1, "optional": 3, "excluded": 1},
                "class_presence": "always_present", "original": _endpoint(0, 8),
                "observed": _bounds(_endpoint(0, 4), _endpoint(0, 4), "unchanged"),
                "completion": _bounds(_endpoint(-3, 8), _endpoint(3, 8), "unresolved"),
            },
            "fraud_no_decision": {
                "reference_label": 1, "outcome": "no_decision",
                "class_records": {"required": 1, "optional": 3, "excluded": 1},
                "class_presence": "always_present", "original": _endpoint(0, 12),
                "observed": _bounds(_endpoint(0, 4), _endpoint(0, 4), "unchanged"),
                "completion": _bounds(_endpoint(-3, 8), _endpoint(3, 8), "unresolved"),
            },
        },
    }


def _assert_rejected(sources, output):
    before = set(output.parent.rglob("*"))
    with pytest.raises((ValueError, OSError)):
        rates.compare_label_rates(*sources)
    with pytest.raises((ValueError, OSError)):
        rates.write_label_rates(*sources, output)
    assert not output.exists() and not output.is_symlink()
    assert set(output.parent.rglob("*")) == before


def test_real_six_source_report_has_literal_rates_and_complete_unchanged_v1(sources):
    before = _snapshot(sources)
    reference = sensitivity.compare_label_sensitivity(*sources)
    reference_bytes = _encoded(reference)
    report = rates.compare_label_rates(*sources)
    assert report == {
        "schema": "lurebench-label-rates-v1", "reference_report": reference,
        "analysis": _expected_analysis(), "limitations": LIMITATIONS,
    }
    assert list(report["analysis"]["metrics"]) == list(METRIC_NAMES)
    assert _encoded(report["reference_report"]) == reference_bytes
    assert _encoded(sensitivity.compare_label_sensitivity(*sources)) == reference_bytes
    nested = report["reference_report"]
    assert set(nested) == {
        "schema", "task", "reference_policy", "sources", "review_coverage", "analysis",
        "limitations",
    }
    assert nested["schema"] == "lurebench-label-sensitivity-v1"
    assert nested["sources"] == {
        name + "_sha256": _sha(path) for name, path in zip(SOURCE_NAMES, sources, strict=True)
    }
    assert nested["analysis"]["outcomes"] == {
        "baseline": {"positive": 2, "negative": 8, "abstained": 2, "error": 3, "pending": 5},
        "candidate": {"positive": 7, "negative": 3, "abstained": 3, "error": 2, "pending": 5},
    }
    assert [case["original_label"] for case in nested["analysis"]["cases"]] == [1, 0, 1, 0, 1]
    assert [case["allowed_labels"] for case in nested["analysis"]["cases"]] == [
        [0], [1], [0, 1], [0, 1], [0, 1],
    ]
    assert _snapshot(sources) == before
    raw = _encoded(report)
    for private in (b"PRIVATE_SHARED_BODY", b"private-reviewer-alpha", str(sources[0].parent).encode()):
        assert private not in raw
    # IDs and source hashes intentionally remain private, not anonymized.
    assert b"agreed-benign" in raw and _sha(sources[0]).encode() in raw


def test_prefix_ratio_example_uses_a_shared_denominator_and_unreduced_counts(tmp_path):
    records = [Lure(name, "Synthetic", 1, "ai", "phishing")
               for name in ("required", "optional-low", "optional-high")]
    paths = _make_sources(tmp_path, records,
                          [("benign", "benign"), ("benign", "fraud"), ("uncertain", "fraud")],
                          [(.7, .1), (.7, .7), (.1, .1)],
                          [(.1, .1), (.1, .1), (.7, .7)])
    metric = rates.compare_label_rates(*paths)["analysis"]["metrics"]["false_positive_response"]
    assert metric == {
        "reference_label": 0, "outcome": "positive",
        "class_records": {"required": 1, "optional": 2, "excluded": 0},
        "class_presence": "always_present", "original": None,
        "observed": _bounds(_endpoint(-3, 4), _endpoint(1, 4), "unresolved"),
        "completion": _bounds(_endpoint(-3, 4), _endpoint(1, 4), "unresolved"),
    }


def test_single_ambiguous_case_reports_conditional_not_joint_class_rates(tmp_path):
    paths = _make_sources(tmp_path, [Lure("ambiguous", "Synthetic", 1, "ai", "phishing")],
                          [("benign", "fraud")], [(.1, .1)], [(.7, .7)])
    report = rates.compare_label_rates(*paths)
    metrics = report["analysis"]["metrics"]
    for key, reference, outcome, count, direction in (
        ("false_positive_response", 0, "positive", 2, "increased"),
        ("false_negative_response", 1, "negative", -2, "decreased"),
        ("benign_no_decision", 0, "no_decision", 0, "unchanged"),
        ("fraud_no_decision", 1, "no_decision", 0, "unchanged"),
    ):
        assert metrics[key] == {
            "reference_label": reference, "outcome": outcome,
            "class_records": {"required": 0, "optional": 1, "excluded": 0},
            "class_presence": "sometimes_absent",
            "original": _endpoint(count, 2) if reference == 1 else None,
            "observed": _bounds(_endpoint(count, 2), _endpoint(count, 2), direction),
            "completion": _bounds(_endpoint(count, 2), _endpoint(count, 2), direction),
        }
    assert report["limitations"] == LIMITATIONS


@pytest.mark.parametrize("reference", [0, 1], ids=["benign", "fraud"])
def test_absent_classes_are_null_and_stored_original_may_be_outside_allowed_labels(tmp_path, reference):
    judgment = "benign" if reference == 0 else "fraud"
    paths = _make_sources(tmp_path, [Lure("opposite-original", "Synthetic", 1 - reference,
                                       "ai", "benign" if reference == 1 else "phishing")],
                          [(judgment, judgment)], [(.1, .1)], [(.7, .7)])
    metrics = rates.compare_label_rates(*paths)["analysis"]["metrics"]
    for key, label, delta, direction in (
        ("false_positive_response", 0, 2, "increased"),
        ("false_negative_response", 1, -2, "decreased"),
        ("benign_no_decision", 0, 0, "unchanged"),
        ("fraud_no_decision", 1, 0, "unchanged"),
    ):
        metric = metrics[key]
        if label == reference:
            assert metric["class_presence"] == "always_present"
            assert metric["class_records"] == {"required": 1, "optional": 0, "excluded": 0}
            assert metric["original"] is None
            expected = _bounds(_endpoint(delta, 2), _endpoint(delta, 2), direction)
        else:
            assert metric["class_presence"] == "always_absent"
            assert metric["class_records"] == {"required": 0, "optional": 0, "excluded": 1}
            assert metric["original"] == _endpoint(delta, 2)
            expected = _bounds(None, None, "undefined")
        assert metric["observed"] == expected
        assert metric["completion"] == expected


@pytest.mark.parametrize("reference,key,observed,lower,upper,direction", [
    (0, "false_positive_response", -1, -3, 0, "decreased"),
    (1, "false_negative_response", 2, 0, 3, "increased"),
    (0, "benign_no_decision", -1, -2, 1, "decreased"),
    (1, "fraud_no_decision", -1, -2, 1, "decreased"),
])
def test_asymmetric_pending_slots_use_the_correct_completion_side(
        tmp_path, reference, key, observed, lower, upper, direction):
    judgment = "benign" if reference == 0 else "fraud"
    paths = _make_sources(tmp_path, [Lure("case", "Synthetic", reference, "ai",
                                       "benign" if reference == 0 else "phishing")],
                          [(judgment, judgment)], [("pending", "pending", .7, "error")],
                          [("pending", .1, .1, "abstained")])
    metric = rates.compare_label_rates(*paths)["analysis"]["metrics"][key]
    assert metric["original"] == _endpoint(observed, 4)
    assert metric["observed"] == _bounds(_endpoint(observed, 4), _endpoint(observed, 4), direction)
    assert metric["completion"] == _bounds(_endpoint(lower, 4), _endpoint(upper, 4), "unresolved")


def test_original_rate_can_be_defined_and_outside_the_allowed_reference_envelope(tmp_path):
    records = [Lure("required", "Synthetic A", 0, "ai", "benign"),
               Lure("excluded", "Synthetic B", 0, "ai", "benign")]
    paths = _make_sources(tmp_path, records, [("benign", "benign"), ("fraud", "fraud")],
                          [(.7, .7), (.1, .1)], [(.1, .1), (.7, .7)])
    metric = rates.compare_label_rates(*paths)["analysis"]["metrics"]["false_positive_response"]
    assert metric["original"] == _endpoint(0, 4)
    assert metric["observed"] == _bounds(_endpoint(-2, 2), _endpoint(-2, 2), "decreased")


def test_reordered_evidence_and_trial_rows_do_not_change_rates(sources):
    before = rates.compare_label_rates(*sources)
    for index, field in ((2, "outcomes"), (4, "outcomes"), (5, "records")):
        document = _read(sources[index])
        document[field].reverse()
        if field == "outcomes":
            for row in document[field]:
                row["trial"] = 5 - row["trial"]
        _write(sources[index], document)
    after = rates.compare_label_rates(*sources)
    assert after["analysis"] == _expected_analysis()
    assert after["reference_report"]["analysis"] == before["reference_report"]["analysis"]
    for name in ("baseline_outcomes", "candidate_outcomes", "evidence"):
        assert (after["reference_report"]["sources"][name + "_sha256"]
                != before["reference_report"]["sources"][name + "_sha256"])


def test_private_canonical_create_only_publication_and_exact_read_only_replay(sources, tmp_path):
    output = tmp_path / "rates.json"
    original_sources = _snapshot(sources)
    report = rates.write_label_rates(*sources, output)
    assert report["analysis"] == _expected_analysis()
    assert output.read_bytes() == _encoded(report)
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600
    assert _snapshot(sources) == original_sources
    before = _snapshot((*sources, output))
    children = set(tmp_path.rglob("*"))
    assert rates.verify_label_rates(*sources, output) == {
        "schema": "lurebench-label-rates-verification-v1", "matches_replay": True,
        "sources": {name + "_sha256": _sha(path)
                    for name, path in zip(SOURCE_NAMES, sources, strict=True)},
        "supplied_report_sha256": _sha(output), "limitations": LIMITATIONS,
    }
    with pytest.raises(FileExistsError):
        rates.write_label_rates(*sources, output)
    assert _snapshot((*sources, output)) == before
    assert set(tmp_path.rglob("*")) == children


def test_old_and_new_cli_commands_coexist_without_changing_v1_bytes(sources, tmp_path, capsys):
    legacy = tmp_path / "sensitivity-v1.json"
    output = tmp_path / "rates-v1.json"
    assert main(["compare-label-sensitivity", *_args(sources), "--out", str(legacy)]) == 0
    old_stdout = json.loads(capsys.readouterr().out)
    legacy_before = _snapshot((legacy,))
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(legacy)]) == 0
    old_verification = json.loads(capsys.readouterr().out)
    assert old_verification["schema"] == "lurebench-label-sensitivity-verification-v1"
    assert old_verification["matches_replay"] is True
    # Pending/error slots and unresolved directions are not a publication failure.
    assert main(["compare-label-rates", *_args(sources), "--out", str(output)]) == 0
    published = json.loads(capsys.readouterr().out)
    assert published == _read(output)
    assert published["analysis"] == _expected_analysis()
    assert published["reference_report"] == old_stdout
    assert _encoded(published["reference_report"]) == legacy.read_bytes()
    before = _snapshot((*sources, legacy, output))
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified == rates.verify_label_rates(*sources, output)
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(legacy)]) == 0
    assert json.loads(capsys.readouterr().out) == old_verification
    assert main(["compare-label-rates", *_args(sources), "--out", str(output)]) == 2
    assert _snapshot((*sources, legacy, output)) == before
    assert _snapshot((legacy,)) == legacy_before


def test_neither_replay_accepts_the_other_report_version(sources, tmp_path):
    legacy = tmp_path / "old.json"
    output = tmp_path / "new.json"
    sensitivity.write_label_sensitivity(*sources, legacy)
    rates.write_label_rates(*sources, output)
    before = _snapshot((*sources, legacy, output))
    assert rates.verify_label_rates(*sources, legacy)["matches_replay"] is False
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is False
    assert main(["verify-label-rates", *_args(sources), "--report", str(legacy)]) == 1
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, legacy, output)) == before


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
def test_each_exact_source_byte_binding_matters_even_when_analysis_is_unchanged(sources, tmp_path, index):
    output = tmp_path / "rates.json"
    original = rates.write_label_rates(*sources, output)
    sources[index].write_bytes(sources[index].read_bytes() + (b"\n" if index == 0 else b" "))
    if index == 0:
        for bound_index in (1, 3, 5):
            document = _read(sources[bound_index])
            document["dataset_sha256"] = _sha(sources[0])
            _write(sources[bound_index], document)
    for plan_index in ((1, 3) if index == 0 else (index,) if index in (1, 3) else ()):
        document = _read(sources[plan_index + 1])
        document["plan_sha256"] = _sha(sources[plan_index])
        _write(sources[plan_index + 1], document)
    current = rates.compare_label_rates(*sources)
    assert current["analysis"] == _expected_analysis()
    assert current["reference_report"]["analysis"] == original["reference_report"]["analysis"]
    key = SOURCE_NAMES[index] + "_sha256"
    assert current["reference_report"]["sources"][key] == _sha(sources[index])
    assert current["reference_report"]["sources"][key] != original["reference_report"]["sources"][key]
    before = _snapshot((*sources, output))
    verification = rates.verify_label_rates(*sources, output)
    assert verification["matches_replay"] is False
    assert verification["sources"] == current["reference_report"]["sources"]
    assert verification["supplied_report_sha256"] == _sha(output)
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("name", SOURCE_NAMES)
def test_tampered_nested_source_hashes_cannot_be_used_as_source_truth(sources, tmp_path, name):
    output = tmp_path / "rates.json"
    report = rates.write_label_rates(*sources, output)
    report["reference_report"]["sources"][name + "_sha256"] = "0" * 64
    _write(output, report)
    before = _snapshot((*sources, output))
    verification = rates.verify_label_rates(*sources, output)
    assert verification["matches_replay"] is False
    assert verification["sources"][name + "_sha256"] != "0" * 64
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("mutation", [
    "rate-numerator", "rate-denominator", "presence", "original-label", "outcome-count",
    "coverage", "nested-limitation", "limitation", "extra-key", "whitespace", "pretty-json",
    "empty", "non-json", "invalid-utf8", "duplicate-key", "at-byte-limit",
])
def test_bounded_readable_mismatches_exit_one_without_parsing_or_repair(
        sources, tmp_path, capsys, mutation):
    output = tmp_path / "private-rate-report.json"
    report = rates.write_label_rates(*sources, output)
    metric = report["analysis"]["metrics"]["false_positive_response"]
    if mutation == "rate-numerator":
        metric["observed"]["lower"]["numerator"] += 1
    elif mutation == "rate-denominator":
        metric["observed"]["lower"]["denominator"] *= 2
    elif mutation == "presence":
        metric["class_presence"] = "sometimes_absent"
    elif mutation == "original-label":
        report["reference_report"]["analysis"]["cases"][0]["original_label"] = 0
    elif mutation == "outcome-count":
        report["reference_report"]["analysis"]["cases"][0]["candidate"]["positive"] += 1
    elif mutation == "coverage":
        report["reference_report"]["review_coverage"]["agreed_benign"] += 1
    elif mutation == "nested-limitation":
        report["reference_report"]["limitations"].reverse()
    elif mutation == "limitation":
        report["limitations"].reverse()
    elif mutation == "extra-key":
        report["PRIVATE_EXTRA_VALUE"] = True
    raw_variants = {
        "whitespace": output.read_bytes() + b" ",
        "pretty-json": json.dumps(report, indent=2).encode(),
        "empty": b"", "non-json": b"PRIVATE_INVALID_REPORT",
        "invalid-utf8": b"\xffPRIVATE_INVALID_REPORT",
        "duplicate-key": b'{"PRIVATE_DUPLICATE":0,"PRIVATE_DUPLICATE":1}',
    }
    if mutation == "at-byte-limit":
        with output.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024)
    else:
        output.write_bytes(raw_variants.get(mutation, _encoded(report)))
    before = _snapshot((*sources, output))
    children = set(tmp_path.rglob("*"))
    verification = rates.verify_label_rates(*sources, output)
    assert verification == {
        "schema": "lurebench-label-rates-verification-v1", "matches_replay": False,
        "sources": {name + "_sha256": _sha(path)
                    for name, path in zip(SOURCE_NAMES, sources, strict=True)},
        "supplied_report_sha256": _sha(output), "limitations": LIMITATIONS,
    }
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == verification
    for secret in ("PRIVATE_", str(tmp_path), "private-rate-report.json"):
        assert secret not in captured.out + captured.err
    assert _snapshot((*sources, output)) == before
    assert set(tmp_path.rglob("*")) == children


@pytest.mark.parametrize("index", [1, 3, 5], ids=["baseline-plan", "candidate-plan", "evidence"])
def test_every_dataset_binding_is_required(sources, tmp_path, index):
    document = _read(sources[index])
    document["dataset_sha256"] = "0" * 64
    _write(sources[index], document)
    if index in (1, 3):
        document = _read(sources[index + 1])
        document["plan_sha256"] = _sha(sources[index])
        _write(sources[index + 1], document)
    _assert_rejected(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index", [2, 4], ids=["baseline", "candidate"])
@pytest.mark.parametrize("mutation", [
    "missing", "duplicate", "unknown-id", "wrong-text", "wrong-plan", "boolean-trial",
    "float-trial", "out-of-grid-trial", "boolean-score", "nonresponse-score", "unknown-status",
])
def test_invalid_outcome_grid_and_binding_cannot_be_silently_dropped(sources, tmp_path, index, mutation):
    document = _read(sources[index])
    row = document["outcomes"][0]
    if mutation == "missing":
        document["outcomes"].pop()
    elif mutation == "duplicate":
        document["outcomes"][1] = dict(row)
    elif mutation == "unknown-id":
        row["id"] = "PRIVATE_UNKNOWN_RECORD"
    elif mutation == "wrong-text":
        row["text_sha256"] = "0" * 64
    elif mutation == "wrong-plan":
        document["plan_sha256"] = "0" * 64
    elif mutation == "boolean-trial":
        row["trial"] = True
    elif mutation == "float-trial":
        row["trial"] = 1.0
    elif mutation == "out-of-grid-trial":
        row["trial"] = 5
    elif mutation == "boolean-score":
        row["score"] = True
    elif mutation == "nonresponse-score":
        row["status"] = "pending"
    else:
        row["status"] = "PRIVATE_UNKNOWN_STATUS"
    _write(sources[index], document)
    _assert_rejected(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("mutation", ["dataset", "missing", "duplicate", "unknown-id", "wrong-text"])
def test_evidence_cannot_shrink_or_change_the_cohort(sources, tmp_path, mutation):
    if mutation == "dataset":
        sources[0].write_bytes(sources[0].read_bytes() + b"\n")
    else:
        document = _read(sources[5])
        if mutation == "missing":
            document["records"].pop()
        elif mutation == "duplicate":
            document["records"][1] = dict(document["records"][0])
        elif mutation == "unknown-id":
            document["records"][0]["id"] = "PRIVATE_UNKNOWN_RECORD"
        else:
            document["records"][0]["text_sha256"] = "0" * 64
        _write(sources[5], document)
    _assert_rejected(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("field,value", [("task", "provenance"), ("threshold", .5), ("trials", 3)])
def test_systems_must_share_task_threshold_and_trial_count(sources, tmp_path, field, value):
    options = {"task": "fraud", "threshold": .7, "trials": 4}
    options[field] = value
    replacement = tmp_path / "different-study"
    prepare_trials(sources[0], replacement, name="candidate", context="synthetic", **options)
    changed = (*sources[:3], replacement / "plan.json", replacement / "outcomes.json", sources[5])
    _assert_rejected(changed, tmp_path / "must-not-exist.json")


def test_matching_provenance_tasks_are_still_ineligible(tmp_path):
    paths = _make_sources(tmp_path, [Lure("case", "Synthetic", 1, "human", "phishing")],
                          [("fraud", "fraud")], [(.1, .1)], [(.7, .7)], task="provenance")
    _assert_rejected(paths, tmp_path / "must-not-exist.json")


def test_source_bound_plans_require_two_trials_even_with_a_complete_one_trial_grid(sources, tmp_path):
    for plan_index in (1, 3):
        plan = _read(sources[plan_index])
        plan["trials"] = 1
        _write(sources[plan_index], plan)
        outcomes = _read(sources[plan_index + 1])
        outcomes["plan_sha256"] = _sha(sources[plan_index])
        outcomes["outcomes"] = [row for row in outcomes["outcomes"] if row["trial"] == 1]
        _write(sources[plan_index + 1], outcomes)
    _assert_rejected(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
@pytest.mark.parametrize("raw", [b"", b"{}", b'{"PRIVATE_SECRET":0,"PRIVATE_SECRET":1}', b"\xff"])
def test_malformed_sources_reject_both_commands_and_keep_errors_private(sources, tmp_path, capsys, index, raw):
    retained = tmp_path / "already-published.json"
    rates.write_label_rates(*sources, retained)
    sources[index].write_bytes(raw)
    before = _snapshot((*sources, retained))
    output = tmp_path / "PRIVATE_NEW_REPORT.json"
    _assert_rejected(sources, output)
    with pytest.raises((ValueError, OSError)):
        rates.verify_label_rates(*sources, retained)
    assert main(["compare-label-rates", *_args(sources), "--out", str(output)]) == 2
    assert main(["verify-label-rates", *_args(sources), "--report", str(retained)]) == 2
    captured = capsys.readouterr()
    for secret in ("PRIVATE_", str(tmp_path), "private-reviewer-alpha", "agreed-benign"):
        assert secret not in captured.out + captured.err
    assert not output.exists()
    assert _snapshot((*sources, retained)) == before


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
@pytest.mark.parametrize("kind", ["symlink", "directory", "missing", "symlink-parent"])
def test_sources_require_existing_regular_files(sources, tmp_path, index, kind):
    replacement = tmp_path / "invalid-source"
    if kind == "symlink":
        replacement.symlink_to(sources[index])
    elif kind == "directory":
        replacement.mkdir()
    elif kind == "symlink-parent":
        replacement.symlink_to(sources[index].parent, target_is_directory=True)
        replacement /= sources[index].name
    changed = list(sources)
    changed[index] = replacement
    _assert_rejected(changed, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index,limit", [
    (0, 64 * 1024 * 1024), (1, 64 * 1024), (2, 16 * 1024 * 1024),
    (3, 64 * 1024), (4, 16 * 1024 * 1024), (5, 16 * 1024 * 1024),
], ids=SOURCE_NAMES)
def test_source_byte_caps_apply_before_publication(sources, tmp_path, index, limit):
    with sources[index].open("wb") as stream:
        stream.truncate(limit + 1)
    _assert_rejected(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("kind", ["oversized", "symlink", "directory", "missing", "symlink-parent"])
def test_invalid_report_intake_exits_two_without_disclosing_the_path(sources, tmp_path, capsys, kind):
    output = tmp_path / "PRIVATE_REPORT_LOCATION"
    if kind == "oversized":
        with output.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
    elif kind == "symlink":
        output.symlink_to(sources[5])
    elif kind == "directory":
        output.mkdir()
    elif kind == "symlink-parent":
        output.symlink_to(sources[5].parent, target_is_directory=True)
        output /= sources[5].name
    before = _snapshot(sources)
    with pytest.raises((ValueError, OSError)):
        rates.verify_label_rates(*sources, output)
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 2
    captured = capsys.readouterr()
    assert str(tmp_path) not in captured.out + captured.err
    assert "PRIVATE_REPORT_LOCATION" not in captured.out + captured.err
    assert _snapshot(sources) == before


@pytest.mark.parametrize("kind", ["file", "directory", "symlink", "dangling-symlink"])
def test_publication_never_replaces_an_existing_entry(sources, tmp_path, kind):
    output = tmp_path / "existing-report"
    target = tmp_path / "retained-target"
    target.write_bytes(b"private retained target")
    if kind == "file":
        output.write_bytes(b"private retained report")
    elif kind == "directory":
        output.mkdir()
    else:
        output.symlink_to(target if kind == "symlink" else tmp_path / "missing-target")
    before = _snapshot((*sources, target))
    children = set(tmp_path.rglob("*"))
    with pytest.raises((ValueError, OSError)):
        rates.write_label_rates(*sources, output)
    assert main(["compare-label-rates", *_args(sources), "--out", str(output)]) == 2
    assert _snapshot((*sources, target)) == before
    assert set(tmp_path.rglob("*")) == children
    if kind == "file":
        assert output.read_bytes() == b"private retained report"
    elif kind == "directory":
        assert output.is_dir() and not list(output.iterdir())
    else:
        assert output.is_symlink()


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
def test_no_source_may_be_overwritten_by_the_report(sources, index):
    before = _snapshot(sources)
    with pytest.raises((ValueError, OSError)):
        rates.write_label_rates(*sources, sources[index])
    assert _snapshot(sources) == before


def test_publication_rejects_symlink_parent_without_creating_a_target(sources, tmp_path):
    parent = tmp_path / "alias"
    parent.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises((ValueError, OSError)):
        rates.write_label_rates(*sources, parent / "must-not-exist.json")
    assert not (tmp_path / "must-not-exist.json").exists()


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
def test_sources_are_rechecked_after_rate_calculation_before_publication(sources, tmp_path, monkeypatch, index):
    original = rates.compute_label_rates

    def changed(cases):
        result = original(cases)
        sources[index].write_bytes(sources[index].read_bytes() + b" ")
        return result

    monkeypatch.setattr(rates, "compute_label_rates", changed)
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        rates.write_label_rates(*sources, output)
    assert not output.exists()


def test_report_replaced_during_replay_is_rejected_not_repaired(sources, tmp_path, monkeypatch):
    output = tmp_path / "rates.json"
    rates.write_label_rates(*sources, output)
    original = rates.compare_label_rates

    def changed(*args):
        result = original(*args)
        output.write_bytes(b"private concurrent replacement")
        return result

    monkeypatch.setattr(rates, "compare_label_rates", changed)
    with pytest.raises(ValueError):
        rates.verify_label_rates(*sources, output)
    assert output.read_bytes() == b"private concurrent replacement"


def test_whole_produced_report_is_capped_before_publication(sources, tmp_path, monkeypatch):
    assert rates.MAX_REPORT_BYTES == 16 * 1024 * 1024
    # Exercise the outer serialization boundary, independently of case-count
    # admission, without allocating a large valid trial grid or making model calls.
    monkeypatch.setattr(rates, "compute_label_rates", lambda cases: {"padding": "x" * (16 * 1024 * 1024)})
    before = _snapshot(sources)
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError):
        rates.write_label_rates(*sources, output)
    assert not output.exists()
    assert _snapshot(sources) == before


@pytest.mark.parametrize("operation,api,flag", [
    ("compare-label-rates", "write_label_rates", "--out"),
    ("verify-label-rates", "verify_label_rates", "--report"),
])
@pytest.mark.parametrize("exception", [ValueError, OSError, TypeError, RuntimeError])
def test_cli_never_leaks_exception_messages(sources, tmp_path, capsys, monkeypatch, operation, api, flag, exception):
    output = tmp_path / "PRIVATE_OUTPUT_LOCATION"
    secret = "PRIVATE_MESSAGE_BODY private-reviewer-alpha " + str(tmp_path)

    def fail(*args, **kwargs):
        raise exception(secret)

    monkeypatch.setattr(rates, api, fail)
    assert main([operation, *_args(sources), flag, str(output)]) == 2
    captured = capsys.readouterr()
    for marker in ("PRIVATE_", "private-reviewer-alpha", str(tmp_path), "Traceback"):
        assert marker not in captured.out + captured.err
    assert captured.err.strip()
    assert not output.exists()


def test_compare_write_verify_and_cli_are_offline_without_model_imports(sources, tmp_path, monkeypatch, capsys):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "openai", "anthropic", "inspect_ai"}:
            pytest.fail("conditional rate reporting imported a model/provider framework")
        return original(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("conditional rate reporting attempted network access")

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    output = tmp_path / "offline-rates.json"
    assert rates.compare_label_rates(*sources)["analysis"] == _expected_analysis()
    assert main(["compare-label-rates", *_args(sources), "--out", str(output)]) == 0
    capsys.readouterr()
    assert rates.verify_label_rates(*sources, output)["matches_replay"] is True
    assert main(["verify-label-rates", *_args(sources), "--report", str(output)]) == 0
