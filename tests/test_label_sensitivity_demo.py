"""The offline tutorial is private, create-only and reproducible from retained inputs."""

import builtins
import hashlib
import itertools
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from lurebench.label_evidence import load_label_evidence
from lurebench.label_sensitivity import verify_label_sensitivity
from lurebench.trial_comparison import verify_trial_comparison
from scripts import run_label_sensitivity_demo as demo

ROOT = Path(__file__).resolve().parents[1]
SOURCE_NAMES = ("dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
                "candidate_outcomes", "evidence")


def snapshot(directory):
    return {path.relative_to(directory).as_posix(): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()}


def source_paths(directory, summary):
    return tuple(directory / summary["sources"][name] for name in SOURCE_NAMES)


@pytest.fixture
def artifact(tmp_path):
    output = tmp_path / "demo"
    return output, demo.run(output)


def test_positive_legacy_comparison_can_reverse_without_relabeling(artifact):
    output, summary = artifact
    assert summary["schema"] == "lurebench-label-sensitivity-demo-v1"
    assert summary["synthetic"] is True
    assert summary["provider_calls"] == 0
    assert summary["baseline_answered_accuracy"] == 0.8
    assert summary["candidate_answered_accuracy"] == 1.0
    assert summary["original"] == {"correct": 2, "wrong": -2}
    assert summary["observed"] == summary["completion"] == {
        metric: {"lower": -2, "upper": 2, "direction": "unresolved"}
        for metric in ("correct", "wrong")
    }
    assert "not model measurements" in summary["message"]
    assert "not adjudication" in summary["message"]

    dataset, _, _, _, _, evidence = source_paths(output, summary)
    records = [json.loads(line) for line in dataset.read_text().splitlines()]
    report = json.loads((output / summary["report"]).read_bytes())
    cases = report["analysis"]["cases"]
    assert len(records) == len(cases) == report["analysis"]["records"] == 5
    assert [case["id"] for case in cases] == [record["id"] for record in records]
    assert [case["original_label"] for case in cases] == [record["label"] for record in records]
    assert all(record["meta"]["synthetic"] and "not a real message" in record["text"]
               for record in records)

    # Independent enumeration uses one reference per case for BOTH systems and trials.
    def differences(references):
        result = {"correct": 0, "wrong": 0}
        for case, reference in zip(cases, references, strict=True):
            for metric, positive in (("correct", reference == 1), ("wrong", reference == 0)):
                category = "positive" if positive else "negative"
                result[metric] += case["candidate"][category] - case["baseline"][category]
        return result

    stored = [record["label"] for record in records]
    assert differences(stored) == summary["original"]
    alternative = [0 if case["id"] == "synthetic-disputed" else label
                   for case, label in zip(cases, stored, strict=True)]
    assert all(label in case["allowed_labels"]
               for case, label in zip(cases, alternative, strict=True))
    assert differences(alternative) == {"correct": -2, "wrong": 2}
    all_differences = [differences(labels) for labels in
                       itertools.product(*(case["allowed_labels"] for case in cases))]
    for metric in ("correct", "wrong"):
        assert min(row[metric] for row in all_differences) == summary["observed"][metric]["lower"]
        assert max(row[metric] for row in all_differences) == summary["observed"][metric]["upper"]

    admitted = load_label_evidence(dataset, evidence)
    assert admitted["allowed_labels"] == {case["id"]: case["allowed_labels"] for case in cases}
    coverage = summary["review_coverage"]
    assert coverage == report["review_coverage"] == admitted["review_coverage"]
    assert {key: value for key, value in coverage.items() if key != "pairs"} == {
        "records": 5, "agreed_benign": 1, "agreed_fraud": 1,
        "disagreed": 1, "uncertain": 1, "unreviewed": 1,
    }
    assert len(coverage["pairs"]) == 16
    assert sum(coverage["pairs"].values()) == 5
    assert all(case["baseline"] == case["candidate"] for case in cases
               if case["id"] != "synthetic-disputed")


def test_inputs_templates_reports_and_read_only_replay_are_retained(artifact):
    output, summary = artifact
    before = snapshot(output)
    assert set(before) == {
        "messages.jsonl", "baseline/plan.json", "baseline/outcomes.json",
        "candidate/plan.json", "candidate/outcomes.json", "baseline-observed.json",
        "candidate-observed.json", "evidence-template.json", "evidence.json",
        "legacy-comparison.json", "label-sensitivity.json", "replay.json", "demo.json",
    }
    assert json.loads(before["demo.json"]) == summary
    paths = source_paths(output, summary)
    assert verify_trial_comparison(*paths[:-1], output / summary["legacy_report"])["matches_replay"]
    verification = verify_label_sensitivity(*paths, output / summary["report"])
    assert summary["matches_replay"] is verification["matches_replay"] is True
    assert json.loads(before[summary["replay"]]) == verification
    assert snapshot(output) == before

    report = json.loads(before[summary["report"]])
    assert report["sources"] == {
        name + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in zip(SOURCE_NAMES, paths, strict=True)
    }
    template = json.loads(before["evidence-template.json"])
    assert template["reviewers"] == ["synthetic-reviewer-a", "synthetic-reviewer-b"]
    assert all(row["judgments"] == ["unreviewed", "unreviewed"] for row in template["records"])
    for name in ("baseline", "candidate"):
        pending = json.loads(before[f"{name}/outcomes.json"])["outcomes"]
        observed = json.loads(before[f"{name}-observed.json"])["outcomes"]
        assert len(pending) == len(observed) == 10
        assert all(row["status"] == "pending" and row["score"] is None for row in pending)
        assert all(row["status"] == "scored" for row in observed)
        assert [(row["id"], row["trial"], row["text_sha256"]) for row in pending] == [
            (row["id"], row["trial"], row["text_sha256"]) for row in observed
        ]


def test_demo_is_byte_deterministic_and_cannot_overwrite(artifact, tmp_path):
    first, summary = artifact
    before = snapshot(first)
    second = tmp_path / "second"
    assert demo.run(second) == summary
    assert snapshot(second) == before
    with pytest.raises(FileExistsError):
        demo.run(first)
    assert snapshot(first) == before


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_all_artifacts_are_private_even_with_permissive_umask(tmp_path):
    output = tmp_path / "private"
    previous = os.umask(0)
    try:
        demo.run(output)
    finally:
        os.umask(previous)
    for path in (output, *output.rglob("*")):
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)


@pytest.mark.parametrize("kind", ["directory", "file", "symlink", "dangling_symlink"])
def test_existing_output_entries_are_never_replaced(tmp_path, kind):
    output = tmp_path / "existing"
    target = tmp_path / "target"
    if kind == "directory":
        output.mkdir()
        (output / "keep").write_bytes(b"preserve")
    elif kind == "file":
        output.write_bytes(b"preserve")
    else:
        if kind == "symlink":
            target.mkdir()
            (target / "keep").write_bytes(b"preserve")
        output.symlink_to(target)
    before = snapshot(tmp_path)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert snapshot(tmp_path) == before
    if "symlink" in kind:
        assert output.is_symlink()
        assert output.readlink() == target
        assert target.exists() is (kind == "symlink")


def test_symlink_or_missing_parent_is_rejected_without_creating_directories(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError):
        demo.run(alias / "demo")
    assert list(target.iterdir()) == []
    with pytest.raises(FileNotFoundError):
        demo.run(tmp_path / "missing" / "demo")
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("filename", [
    "messages.jsonl", "baseline-observed.json", "evidence.json", "replay.json", "demo.json",
])
def test_each_direct_publication_is_create_only(tmp_path, monkeypatch, filename):
    output = tmp_path / "demo"
    original_write = demo._write_new

    def collide(path, raw):
        if path == output / filename:
            original_write(path, b"existing artifact\n")
        original_write(path, raw)

    monkeypatch.setattr(demo, "_write_new", collide)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert (output / filename).read_bytes() == b"existing artifact\n"


def test_no_network_models_or_providers_are_used(tmp_path, monkeypatch):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name.split(".")[0] in {
            "torch", "transformers", "inspect_ai", "openai", "anthropic", "huggingface_hub",
        }:
            pytest.fail("demo attempted a model or provider import")
        return original_import(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("demo attempted network access")

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    assert demo.run(tmp_path / "offline")["matches_replay"]


@pytest.mark.parametrize("verifier", ["verify_trial_comparison", "verify_label_sensitivity"])
def test_failed_replay_is_not_published_as_a_success(tmp_path, monkeypatch, verifier):
    monkeypatch.setattr(demo, verifier, lambda *args: {"matches_replay": False})
    output = tmp_path / "failed"
    with pytest.raises(ValueError, match="did not reproduce"):
        demo.run(output)
    assert (output / "legacy-comparison.json").exists()
    assert not (output / "replay.json").exists()
    assert not (output / "demo.json").exists()
    before = snapshot(output)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert snapshot(output) == before


def test_script_entrypoint_and_private_failure_output(tmp_path):
    output = tmp_path / "private-directory-name"
    command = [sys.executable, str(ROOT / "scripts/run_label_sensitivity_demo.py"),
               "--out", str(output)]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    assert completed.stderr == ""
    assert json.loads(completed.stdout) == json.loads((output / "demo.json").read_bytes())
    assert str(output) not in completed.stdout
    before = snapshot(output)
    repeated = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert repeated.returncode == 2
    assert repeated.stdout == ""
    assert "existing outputs retained" in repeated.stderr
    assert str(output) not in repeated.stderr
    assert output.name not in repeated.stderr
    assert "Traceback" not in repeated.stderr
    assert snapshot(output) == before


def test_cli_does_not_print_exception_details(tmp_path, monkeypatch, capsys):
    def fail(output):
        raise ValueError("sensitive details and /private/source/path")

    monkeypatch.setattr(demo, "run", fail)
    with pytest.raises(SystemExit) as error:
        demo.main(["--out", str(tmp_path / "unused")])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "label sensitivity demo rejected (ValueError); existing outputs retained\n"
