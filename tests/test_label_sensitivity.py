"""Source-bound API/CLI contract tests; all judgments and outcomes are synthetic."""

import builtins
import hashlib
import json
import os
import socket

import pytest

from lurebench import label_sensitivity as sensitivity
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_comparison import compare_trials
from lurebench.trials import prepare_trials

SOURCE_NAMES = (
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
    "candidate_outcomes", "evidence",
)
LIMITATIONS = [
    "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
    "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
    "one_reference_per_case_shared_across_systems_and_trials",
    "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
    "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
    "source_replay_is_not_execution_authentication_or_deployment_approval",
    "no_relabeling_calibration_threshold_selection_or_new_model_calls",
    "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety",
]
JUDGMENTS = (
    ("benign", "benign"), ("fraud", "fraud"), ("benign", "fraud"),
    ("uncertain", "fraud"), ("unreviewed", "uncertain"),
)


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read(path):
    return json.loads(path.read_bytes())


def _write(path, value):
    path.write_bytes(_json_bytes(value))


def _fill(path, patterns):
    document = _read(path)
    for row in document["outcomes"]:
        item = patterns[row["id"]][row["trial"] - 1]
        scored = type(item) in (int, float)
        row.update(status="scored" if scored else item, score=item if scored else None,
                   error_code="timeout" if item == "error" else None)
    _write(path, document)


def _make_sources(tmp_path, records, judgments, baseline, candidate, *, threshold=.7,
                  task="fraud"):
    """Use the real trial preparation API, not fabricated plan/outcome bindings."""
    dataset = tmp_path / "synthetic-private.jsonl"
    save_jsonl(records, dataset)
    paths = [dataset]
    for name, patterns in (("baseline", baseline), ("candidate", candidate)):
        study = tmp_path / name
        prepare_trials(dataset, study, task=task, name=name, context="synthetic-no-inference",
                       trials=len(patterns[0]), threshold=threshold)
        _fill(study / "outcomes.json", dict(zip((r.id for r in records), patterns, strict=True)))
        paths.extend((study / "plan.json", study / "outcomes.json"))
    evidence = tmp_path / "synthetic-evidence.json"
    _write(evidence, {
        "schema": "lurebench-label-evidence-v1", "task": "fraud",
        "policy": "two-reviewer-agreement-v1", "dataset_sha256": _sha(dataset),
        "reviewers": ["synthetic-reviewer-a", "synthetic-reviewer-b"],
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
    # The two agreements deliberately contradict stored labels. Identical text
    # deliberately belongs to two distinct cases, not one merged reference unit.
    records = [
        Lure("agreed-benign", "Same synthetic private body", 1, "ai", "phishing"),
        Lure("agreed-fraud", "Same synthetic private body", 0, "human", "benign"),
        Lure("disputed", "Synthetic disputed body", 1, "human", "phishing"),
        Lure("uncertain", "Synthetic uncertain body", 0, "ai", "benign"),
        Lure("unreviewed", "Synthetic unreviewed body", 1, "human", "phishing"),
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


def _counts(positive=0, negative=0, abstained=0, error=0, pending=0):
    return dict(positive=positive, negative=negative, abstained=abstained,
                error=error, pending=pending)


def _bound(lower, upper, direction="unresolved"):
    return {"lower": lower, "upper": upper, "direction": direction}


def _metrics(correct, wrong):
    return {"correct": correct, "wrong": wrong}


def _expected_cases():
    # Hand-calculated expectations, independent of the producer's math module.
    definitions = [
        ("agreed-benign", 1, [0], _counts(1, 1, 1, 0, 1), _counts(0, 2, 0, 1, 1),
         _metrics(-1, 1), _metrics(_bound(1, 1, "increased"), _bound(-1, -1, "decreased")),
         _metrics(_bound(0, 2), _bound(-2, 0))),
        ("agreed-fraud", 0, [1], _counts(0, 2, 0, 1, 1), _counts(2, 0, 1, 0, 1),
         _metrics(-2, 2), _metrics(_bound(2, 2, "increased"), _bound(-2, -2, "decreased")),
         _metrics(_bound(1, 3, "increased"), _bound(-3, -1, "decreased"))),
        ("disputed", 1, [0, 1], _counts(0, 4), _counts(4, 0), _metrics(4, -4),
         _metrics(_bound(-4, 4), _bound(-4, 4)), _metrics(_bound(-4, 4), _bound(-4, 4))),
        ("uncertain", 0, [0, 1], _counts(1, 1, 0, 1, 1), _counts(1, 1, 1, 0, 1),
         _metrics(0, 0), _metrics(_bound(0, 0, "unchanged"), _bound(0, 0, "unchanged")),
         _metrics(_bound(-1, 1), _bound(-1, 1))),
        ("unreviewed", 1, [0, 1], _counts(0, 0, 1, 1, 2), _counts(0, 0, 1, 1, 2),
         _metrics(0, 0), _metrics(_bound(0, 0, "unchanged"), _bound(0, 0, "unchanged")),
         _metrics(_bound(-2, 2), _bound(-2, 2))),
    ]
    fields = ("id", "original_label", "allowed_labels", "baseline", "candidate",
              "original", "observed", "completion")
    return [dict(zip(fields, values, strict=True)) for values in definitions]


def _snapshot(paths):
    return {path: (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode)
            for path in paths}


def _args(sources):
    return [part for name, path in zip(SOURCE_NAMES, sources, strict=True)
            for part in ("--" + name.replace("_", "-"), str(path))]


def _assert_rejected_without_output(sources, output):
    with pytest.raises((ValueError, OSError)):
        sensitivity.compare_label_sensitivity(*sources)
    with pytest.raises((ValueError, OSError)):
        sensitivity.write_label_sensitivity(*sources, output)
    assert not output.exists()
    assert not output.is_symlink()


def test_synthetic_fixture_is_admitted_by_existing_trial_comparison(sources):
    report = compare_trials(*sources[:5])
    assert report["task"] == "fraud"
    assert report["threshold"] == .7
    assert len(report["cases"]) == 5
    assert [row["expected_label"] for row in report["cases"]] == [1, 0, 1, 0, 1]


def test_exact_end_to_end_report_preserves_labels_cases_and_nonresponses(sources):
    before = _snapshot(sources)
    report = sensitivity.compare_label_sensitivity(*sources)
    pairs = {f"{a}/{b}": 0 for a in ("benign", "fraud", "uncertain", "unreviewed")
             for b in ("benign", "fraud", "uncertain", "unreviewed")}
    for first, second in JUDGMENTS:
        pairs[f"{first}/{second}"] += 1
    assert report == {
        "schema": "lurebench-label-sensitivity-v1", "task": "fraud",
        "reference_policy": "two-reviewer-agreement-v1",
        "sources": {name + "_sha256": _sha(path)
                    for name, path in zip(SOURCE_NAMES, sources, strict=True)},
        "review_coverage": {
            "records": 5, "agreed_benign": 1, "agreed_fraud": 1, "disagreed": 1,
            "uncertain": 1, "unreviewed": 1, "pairs": pairs,
        },
        "analysis": {
            "schema": "lurebench-label-sensitivity-analysis-v1", "records": 5,
            "trials_per_record": 4, "total_observations_per_system": 20,
            "outcomes": {"baseline": _counts(2, 8, 2, 3, 5),
                         "candidate": _counts(7, 3, 3, 2, 5)},
            "original": _metrics(1, -1),
            "observed": _metrics(_bound(-1, 7), _bound(-7, 1)),
            "completion": _metrics(_bound(-6, 12), _bound(-12, 6)),
            "cases": _expected_cases(),
        },
        "limitations": LIMITATIONS,
    }
    assert _snapshot(sources) == before
    serialized = json.dumps(report)
    assert "synthetic private body" not in serialized
    assert "synthetic-reviewer-a" not in serialized
    assert str(sources[0].parent) not in serialized


@pytest.mark.parametrize("baseline,candidate,expected", [
    ((.1, .1), (.7, .7), _bound(-2, 2)),
    ((.7, .7), (.7, .7), _bound(0, 0, "unchanged")),
    ((.7, .1), (.1, .7), _bound(0, 0, "unchanged")),
])
def test_one_shared_reference_per_case_not_per_system_or_trial(
        tmp_path, baseline, candidate, expected):
    paths = _make_sources(tmp_path, [Lure("case-1", "Synthetic", 1, "ai", "phishing")],
                          [("benign", "fraud")], [baseline], [candidate])
    analysis = sensitivity.compare_label_sensitivity(*paths)["analysis"]
    assert analysis["observed"] == _metrics(expected, expected)
    assert analysis["completion"] == analysis["observed"]


def test_reordering_evidence_and_trial_rows_preserves_case_order_not_source_hashes(sources):
    before = sensitivity.compare_label_sensitivity(*sources)
    for index, field in ((2, "outcomes"), (4, "outcomes"), (5, "records")):
        document = _read(sources[index])
        document[field].reverse()
        if field == "outcomes":
            for row in document[field]:
                row["trial"] = 5 - row["trial"]
        _write(sources[index], document)
    after = sensitivity.compare_label_sensitivity(*sources)
    assert after["analysis"] == before["analysis"]
    assert after["review_coverage"] == before["review_coverage"]
    for name in ("baseline_outcomes", "candidate_outcomes", "evidence"):
        assert after["sources"][name + "_sha256"] != before["sources"][name + "_sha256"]


@pytest.mark.parametrize("field,value", [("task", "provenance"), ("threshold", .5), ("trials", 3)])
def test_same_task_threshold_and_complete_grid_are_required(sources, tmp_path, field, value):
    options = {"task": "fraud", "threshold": .7, "trials": 4}
    options[field] = value
    replacement = tmp_path / "different-study"
    prepare_trials(sources[0], replacement, name="candidate", context="synthetic", **options)
    changed = (*sources[:3], replacement / "plan.json", replacement / "outcomes.json", sources[5])
    _assert_rejected_without_output(changed, tmp_path / "must-not-exist.json")


def test_even_matching_provenance_grids_are_rejected(tmp_path):
    paths = _make_sources(tmp_path, [Lure("case-1", "Synthetic", 1, "human", "phishing")],
                          [("fraud", "fraud")], [(.1, .1)], [(.7, .7)], task="provenance")
    assert compare_trials(*paths[:5])["task"] == "provenance"
    _assert_rejected_without_output(paths, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index", [2, 4], ids=["baseline", "candidate"])
@pytest.mark.parametrize("mutation", ["missing", "duplicate", "unknown-id", "wrong-text",
                                      "wrong-plan", "bad-trial", "boolean-score"])
def test_invalid_outcome_grid_or_binding_is_not_dropped(sources, tmp_path, index, mutation):
    document = _read(sources[index])
    row = document["outcomes"][0]
    if mutation == "missing":
        document["outcomes"].pop()
    elif mutation == "duplicate":
        document["outcomes"][1] = dict(row)
    elif mutation == "unknown-id":
        row["id"] = "not-in-dataset"
    elif mutation == "wrong-text":
        row["text_sha256"] = "0" * 64
    elif mutation == "wrong-plan":
        document["plan_sha256"] = "0" * 64
    elif mutation == "bad-trial":
        row["trial"] = True
    else:
        row["score"] = True
    _write(sources[index], document)
    _assert_rejected_without_output(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index", [1, 3, 5], ids=["baseline-plan", "candidate-plan", "evidence"])
def test_every_dataset_binding_is_required(sources, tmp_path, index):
    document = _read(sources[index])
    document["dataset_sha256"] = "0" * 64
    _write(sources[index], document)
    if index in (1, 3):
        # Keep the outcome binding current so the failure is the dataset binding.
        outcomes = _read(sources[index + 1])
        outcomes["plan_sha256"] = _sha(sources[index])
        _write(sources[index + 1], outcomes)
    _assert_rejected_without_output(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("mutation", ["dataset", "missing-review", "duplicate-review", "wrong-text"])
def test_changed_dataset_or_incomplete_evidence_cannot_change_the_cohort(sources, tmp_path, mutation):
    if mutation == "dataset":
        sources[0].write_bytes(sources[0].read_bytes() + b"\n")
    else:
        document = _read(sources[5])
        if mutation == "missing-review":
            document["records"].pop()
        elif mutation == "duplicate-review":
            document["records"][1] = dict(document["records"][0])
        else:
            document["records"][0]["text_sha256"] = "0" * 64
        _write(sources[5], document)
    _assert_rejected_without_output(sources, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
@pytest.mark.parametrize("raw", [b"{}", b'{"private-secret":0,"private-secret":1}', b"\xff"])
def test_malformed_sources_leave_no_report_and_cli_errors_are_private(
        sources, tmp_path, capsys, index, raw):
    sources[index].write_bytes(raw)
    output = tmp_path / "must-not-exist.json"
    _assert_rejected_without_output(sources, output)
    assert main(["compare-label-sensitivity", *_args(sources), "--out", str(output)]) == 2
    assert not output.exists()
    captured = capsys.readouterr()
    assert "private-secret" not in captured.out + captured.err
    assert str(tmp_path) not in captured.out + captured.err


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
@pytest.mark.parametrize("kind", ["symlink", "directory", "missing"])
def test_sources_must_be_existing_regular_files(sources, tmp_path, index, kind):
    replacement = tmp_path / "invalid-source"
    if kind == "symlink":
        replacement.symlink_to(sources[index])
    elif kind == "directory":
        replacement.mkdir()
    changed = list(sources)
    changed[index] = replacement
    _assert_rejected_without_output(changed, tmp_path / "must-not-exist.json")


@pytest.mark.parametrize("index,limit", [
    (0, 64 * 1024 * 1024), (1, 64 * 1024), (2, 16 * 1024 * 1024),
    (3, 64 * 1024), (4, 16 * 1024 * 1024), (5, 16 * 1024 * 1024),
], ids=SOURCE_NAMES)
def test_source_byte_limits_are_enforced_before_publication(sources, tmp_path, index, limit):
    # Sparse files exercise the real intake limit without allocating large payloads.
    with sources[index].open("wb") as stream:
        stream.truncate(limit + 1)
    _assert_rejected_without_output(sources, tmp_path / "must-not-exist.json")


def test_publication_is_private_canonical_create_only_and_replay_is_read_only(sources, tmp_path):
    output = tmp_path / "sensitivity.json"
    original_sources = _snapshot(sources)
    report = sensitivity.write_label_sensitivity(*sources, output)
    assert report == sensitivity.compare_label_sensitivity(*sources)
    assert output.read_bytes() == _json_bytes(report)
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600
    assert _snapshot(sources) == original_sources
    before = _snapshot((*sources, output))
    children = set(tmp_path.rglob("*"))
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is True
    assert _snapshot((*sources, output)) == before
    assert set(tmp_path.rglob("*")) == children
    with pytest.raises(FileExistsError):
        sensitivity.write_label_sensitivity(*sources, output)
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("kind", ["file", "directory", "symlink", "dangling-symlink"])
def test_publication_never_replaces_an_existing_entry(sources, tmp_path, kind):
    output = tmp_path / "existing-report"
    target = tmp_path / "retained-target"
    target.write_bytes(b"private retained contents")
    if kind == "file":
        output.write_bytes(b"existing private report")
    elif kind == "directory":
        output.mkdir()
    else:
        output.symlink_to(target if kind == "symlink" else tmp_path / "missing-target")
    before = target.read_bytes()
    with pytest.raises((ValueError, OSError)):
        sensitivity.write_label_sensitivity(*sources, output)
    assert target.read_bytes() == before
    if kind == "file":
        assert output.read_bytes() == b"existing private report"
    elif kind == "directory":
        assert output.is_dir() and not list(output.iterdir())
    else:
        assert output.is_symlink()


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
def test_each_source_is_bound_by_its_exact_bytes_even_with_unchanged_analysis(sources, tmp_path, index):
    output = tmp_path / "sensitivity.json"
    original = sensitivity.write_label_sensitivity(*sources, output)
    sources[index].write_bytes(sources[index].read_bytes() + (b"\n" if index == 0 else b" "))
    if index == 0:
        for bound_index in (1, 3, 5):
            document = _read(sources[bound_index])
            document["dataset_sha256"] = _sha(sources[0])
            _write(sources[bound_index], document)
    for plan_index in ((1, 3) if index == 0 else (index,) if index in (1, 3) else ()):
        outcomes = _read(sources[plan_index + 1])
        outcomes["plan_sha256"] = _sha(sources[plan_index])
        _write(sources[plan_index + 1], outcomes)
    current = sensitivity.compare_label_sensitivity(*sources)
    assert current["analysis"] == original["analysis"]
    assert current["review_coverage"] == original["review_coverage"]
    key = SOURCE_NAMES[index] + "_sha256"
    assert current["sources"][key] == _sha(sources[index]) != original["sources"][key]
    before = _snapshot((*sources, output))
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is False
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("name", SOURCE_NAMES)
def test_tampering_any_of_six_report_source_bindings_is_a_read_only_mismatch(sources, tmp_path, name):
    output = tmp_path / "sensitivity.json"
    report = sensitivity.write_label_sensitivity(*sources, output)
    report["sources"][name + "_sha256"] = "0" * 64
    _write(output, report)
    before = _snapshot((*sources, output))
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is False
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("mutation", ["bound", "label", "coverage", "limitation", "whitespace",
                                      "empty", "non-json"])
def test_readable_bounded_report_mismatches_exit_one_without_rewriting(sources, tmp_path, mutation):
    output = tmp_path / "sensitivity.json"
    report = sensitivity.write_label_sensitivity(*sources, output)
    if mutation == "bound":
        report["analysis"]["completion"]["correct"]["lower"] -= 1
    elif mutation == "label":
        report["analysis"]["cases"][0]["original_label"] = 0
    elif mutation == "coverage":
        report["review_coverage"]["pairs"]["benign/benign"] += 1
    elif mutation == "limitation":
        report["limitations"].reverse()
    if mutation == "whitespace":
        output.write_bytes(output.read_bytes() + b" ")
    elif mutation in ("empty", "non-json"):
        output.write_bytes(b"" if mutation == "empty" else b"not a JSON report")
    else:
        _write(output, report)
    before = _snapshot((*sources, output))
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is False
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(output)]) == 1
    assert _snapshot((*sources, output)) == before


@pytest.mark.parametrize("kind", ["oversized", "symlink", "directory", "missing"])
def test_invalid_report_intake_exits_two(sources, tmp_path, capsys, kind):
    output = tmp_path / "private-report-location"
    if kind == "oversized":
        with output.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
    elif kind == "symlink":
        output.symlink_to(sources[5])
    elif kind == "directory":
        output.mkdir()
    with pytest.raises((ValueError, OSError)):
        sensitivity.verify_label_sensitivity(*sources, output)
    assert main(["verify-label-sensitivity", *_args(sources), "--report", str(output)]) == 2
    captured = capsys.readouterr()
    assert str(tmp_path) not in captured.out + captured.err
    assert "private-report-location" not in captured.out + captured.err


@pytest.mark.parametrize("index", range(6), ids=SOURCE_NAMES)
def test_each_source_is_rechecked_for_ordinary_changes_before_publication(
        sources, tmp_path, monkeypatch, index):
    original = sensitivity._capture
    calls = 0

    def changed(paths):
        nonlocal calls
        calls += 1
        if calls == 2:
            sources[index].write_bytes(sources[index].read_bytes() + b" ")
        return original(paths)

    monkeypatch.setattr(sensitivity, "_capture", changed)
    output = tmp_path / "must-not-exist.json"
    with pytest.raises(ValueError, match="changed"):
        sensitivity.write_label_sensitivity(*sources, output)
    assert calls == 2
    assert not output.exists()


def test_report_change_during_replay_is_rejected_not_repaired(sources, tmp_path, monkeypatch):
    output = tmp_path / "sensitivity.json"
    sensitivity.write_label_sensitivity(*sources, output)
    original = sensitivity.compare_label_sensitivity

    def changed(*args):
        result = original(*args)
        output.write_bytes(b"concurrent report replacement")
        return result

    monkeypatch.setattr(sensitivity, "compare_label_sensitivity", changed)
    with pytest.raises(ValueError, match="changed"):
        sensitivity.verify_label_sensitivity(*sources, output)
    assert output.read_bytes() == b"concurrent report replacement"


def test_cli_prepare_compare_verify_and_invalid_source_exit_semantics(sources, tmp_path, capsys):
    evidence = tmp_path / "prepared-evidence.json"
    dataset_before = _snapshot(sources[:1])
    prepare = ["prepare-label-evidence", "--dataset", str(sources[0]),
               "--reviewer", "reviewer-a", "--reviewer", "reviewer-b",
               "--rubric", "synthetic-rubric-v1", "--out", str(evidence)]
    assert main(prepare) == 0
    document = _read(evidence)
    assert document["reviewers"] == ["reviewer-a", "reviewer-b"]
    assert all(row["judgments"] == ["unreviewed", "unreviewed"] for row in document["records"])
    assert document["dataset_sha256"] == _sha(sources[0])
    assert _snapshot(sources[:1]) == dataset_before
    if os.name == "posix":
        assert evidence.stat().st_mode & 0o777 == 0o600
    retained = evidence.read_bytes()
    assert main(prepare) == 2
    assert evidence.read_bytes() == retained
    for row, pair in zip(document["records"], JUDGMENTS, strict=True):
        row["judgments"] = list(pair)
    _write(evidence, document)
    paths = (*sources[:5], evidence)
    output = tmp_path / "cli-sensitivity.json"
    # Pending and error outcomes do not turn valid publication into a failed test.
    assert main(["compare-label-sensitivity", *_args(paths), "--out", str(output)]) == 0
    assert _read(output) == sensitivity.compare_label_sensitivity(*paths)
    before = _snapshot((*paths, output))
    assert main(["verify-label-sensitivity", *_args(paths), "--report", str(output)]) == 0
    assert _snapshot((*paths, output)) == before
    assert main(["compare-label-sensitivity", *_args(paths), "--out", str(output)]) == 2
    assert _snapshot((*paths, output)) == before
    capsys.readouterr()
    evidence.write_bytes(b'{"private-review-secret":0,"private-review-secret":1}')
    corrupted = _snapshot((*paths, output))
    assert main(["verify-label-sensitivity", *_args(paths), "--report", str(output)]) == 2
    absent = tmp_path / "must-not-exist.json"
    assert main(["compare-label-sensitivity", *_args(paths), "--out", str(absent)]) == 2
    assert not absent.exists()
    assert _snapshot((*paths, output)) == corrupted
    captured = capsys.readouterr()
    assert "private-review-secret" not in captured.out + captured.err
    assert str(tmp_path) not in captured.out + captured.err


@pytest.mark.parametrize("reviewers", [[], ["one"], ["one", "two", "three"], ["same", "same"]])
def test_cli_preparation_requires_exactly_two_distinct_reviewers(sources, tmp_path, capsys, reviewers):
    output = tmp_path / "must-not-exist.json"
    args = ["prepare-label-evidence", "--dataset", str(sources[0]), "--rubric", "synthetic",
            "--out", str(output)]
    args.extend(part for reviewer in reviewers for part in ("--reviewer", reviewer))
    try:
        status = main(args)
    except SystemExit as exc:
        status = exc.code
    assert status == 2
    assert not output.exists()
    captured = capsys.readouterr()
    assert str(tmp_path) not in captured.out + captured.err


def test_comparison_and_replay_do_not_import_models_or_access_network(sources, tmp_path, monkeypatch):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "openai", "anthropic", "inspect_ai"}:
            pytest.fail("label sensitivity imported a model or provider framework")
        return original(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("label sensitivity attempted network access")

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    output = tmp_path / "sensitivity.json"
    sensitivity.write_label_sensitivity(*sources, output)
    assert sensitivity.verify_label_sensitivity(*sources, output)["matches_replay"] is True
