"""Focused checks of the private, synthetic, exact-replay rate tutorial."""

import builtins
import copy
import hashlib
import itertools
import json
import os
import socket
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

import pytest

from lurebench.label_evidence import load_label_evidence
from lurebench.label_rates import verify_label_rates
from lurebench.label_sensitivity import compare_label_sensitivity
from scripts import run_label_rates_demo as demo

ROOT = Path(__file__).resolve().parents[1]
SOURCE_NAMES = ("dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
                "candidate_outcomes", "evidence")
METRICS = (
    ("false_positive_response", 0, "positive"),
    ("false_negative_response", 1, "negative"),
    ("benign_no_decision", 0, "no_decision"),
    ("fraud_no_decision", 1, "no_decision"),
)


def snapshot(directory):
    return {path.relative_to(directory).as_posix(): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()}


def source_paths(directory, summary):
    return tuple(directory / summary["sources"][name] for name in SOURCE_NAMES)


def endpoint(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator}


def completed_cases(cases):
    """Enumerate actual pending outcomes, independently of the prefix algorithm."""
    pending = [(index, system) for index, case in enumerate(cases)
               for system in ("baseline", "candidate")
               for _ in range(case[system]["pending"])]
    for outcomes in itertools.product(("positive", "negative", "abstained", "error"),
                                      repeat=len(pending)):
        completed = copy.deepcopy(cases)
        for (index, system), outcome in zip(pending, outcomes, strict=True):
            completed[index][system]["pending"] -= 1
            completed[index][system][outcome] += 1
        yield completed


def enumerated_endpoints(cases, reference, outcome, completion):
    choices = completed_cases(cases) if completion else [cases]
    fractions = set()
    for observed in choices:
        for labels in itertools.product(*(case["allowed_labels"] for case in observed)):
            selected = [case for case, label in zip(observed, labels, strict=True)
                        if label == reference]
            if not selected:
                continue
            denominator = sum(sum(case["baseline"].values()) for case in selected)

            def count(values):
                if outcome == "no_decision":
                    return values["abstained"] + values["error"] + values["pending"]
                return values[outcome]

            numerator = sum(count(case["candidate"]) - count(case["baseline"])
                            for case in selected)
            fractions.add((Fraction(numerator, denominator), denominator, numerator))
    if not fractions:
        return None, None
    low = min(fractions, key=lambda row: (row[0], row[1]))
    high = min(fractions, key=lambda row: (-row[0], row[1]))
    return endpoint(low[2], low[1]), endpoint(high[2], high[1])


@pytest.fixture
def artifact(tmp_path):
    output = tmp_path / "demo"
    return output, demo.run(output)


def test_coupled_denominator_hand_example_and_pending_interpretation(artifact):
    output, summary = artifact
    assert summary["schema"] == "lurebench-label-rates-demo-v1"
    assert summary["synthetic"] is True
    assert summary["provider_calls"] == 0
    analysis = summary["analysis"]
    assert analysis["records"] == 4
    assert analysis["trials_per_record"] == 2
    assert analysis["total_observations_per_system"] == 8
    assert analysis["denominator_policy"] == "all_scheduled_slots_in_nonempty_reference_class"
    metrics = analysis["metrics"]
    fp = metrics["false_positive_response"]
    assert fp["class_records"] == {"required": 1, "optional": 2, "excluded": 1}
    assert fp["class_presence"] == "always_present"
    assert fp["original"] == endpoint(1, 4)
    assert fp["observed"] == fp["completion"] == {
        "lower": endpoint(-3, 4), "upper": endpoint(1, 4), "direction": "unresolved",
    }
    fn = metrics["false_negative_response"]
    assert fn["original"] == endpoint(2, 4)
    assert fn["observed"] == {
        "lower": endpoint(-2, 4), "upper": endpoint(2, 4), "direction": "unresolved",
    }
    assert fn["completion"] == {
        "lower": endpoint(-3, 4), "upper": endpoint(3, 4), "direction": "unresolved",
    }
    nd = metrics["fraud_no_decision"]
    assert nd["observed"] == {
        "lower": endpoint(0, 2), "upper": endpoint(0, 2), "direction": "unchanged",
    }
    assert nd["completion"] == {
        "lower": endpoint(-1, 2), "upper": endpoint(1, 2), "direction": "unresolved",
    }
    assert "unattainable" in summary["message"]
    assert "percentage points, not relative percent changes" in summary["message"]
    assert "not model measurements" in summary["message"]
    assert "not anonymized" in summary["warning"]
    report = json.loads((output / summary["report"]).read_bytes())
    assert report["analysis"] == analysis


@pytest.mark.parametrize("metric,reference,outcome", METRICS)
@pytest.mark.parametrize("mode", ["observed", "completion"])
def test_demo_endpoints_match_exhaustive_shared_reference_completions(
        artifact, metric, reference, outcome, mode):
    output, summary = artifact
    report = json.loads((output / summary["report"]).read_bytes())
    cases = report["reference_report"]["analysis"]["cases"]
    lower, upper = enumerated_endpoints(cases, reference, outcome, mode == "completion")
    actual = summary["analysis"]["metrics"][metric][mode]
    assert actual["lower"] == lower
    assert actual["upper"] == upper


def test_conditional_examples_do_not_turn_absence_into_zero_or_joint_claim(artifact):
    _, summary = artifact
    examples = summary["conditional_examples"]
    assert set(examples) == {"one_ambiguous_case", "benign_only"}
    ambiguous = examples["one_ambiguous_case"]
    assert len(ambiguous["cases"]) == 1
    case = ambiguous["cases"][0]
    assert case["allowed_labels"] == [0, 1]
    assert set(case) == {"id", "original_label", "allowed_labels", "baseline", "candidate"}
    metrics = ambiguous["analysis"]["metrics"]
    for name, value, direction in (("false_positive_response", 2, "increased"),
                                   ("false_negative_response", -2, "decreased")):
        metric = metrics[name]
        assert metric["class_presence"] == "sometimes_absent"
        assert metric["observed"] == metric["completion"] == {
            "lower": endpoint(value, 2), "upper": endpoint(value, 2), "direction": direction,
        }
    assert metrics["false_negative_response"]["original"] is None
    # Each assignment supplies exactly one class, never both together.
    assert {(int(label == 0), int(label == 1)) for label in case["allowed_labels"]} == {
        (1, 0), (0, 1),
    }
    only = examples["benign_only"]["analysis"]["metrics"]
    for name in ("false_negative_response", "fraud_no_decision"):
        metric = only[name]
        assert metric["class_presence"] == "always_absent"
        assert metric["original"] is None
        assert metric["observed"] == metric["completion"] == {
            "lower": None, "upper": None, "direction": "undefined",
        }


def test_exact_source_bindings_v1_preservation_and_read_only_replay(artifact):
    output, summary = artifact
    before = snapshot(output)
    paths = source_paths(output, summary)
    report = json.loads(before[summary["report"]])
    assert report["reference_report"] == compare_label_sensitivity(*paths)
    hashes = {name + "_sha256": hashlib.sha256(path.read_bytes()).hexdigest()
              for name, path in zip(SOURCE_NAMES, paths, strict=True)}
    assert report["reference_report"]["sources"] == hashes
    verification = verify_label_rates(*paths, output / summary["report"])
    assert summary["matches_replay"] is verification["matches_replay"] is True
    assert verification["sources"] == hashes
    assert verification["supplied_report_sha256"] == hashlib.sha256(
        before[summary["report"]]).hexdigest()
    assert json.loads(before[summary["replay"]]) == verification
    assert snapshot(output) == before


def test_retained_sources_are_synthetic_with_untouched_templates(artifact):
    output, summary = artifact
    files = snapshot(output)
    assert set(files) == {
        "messages.jsonl", "baseline/plan.json", "baseline/outcomes.json",
        "candidate/plan.json", "candidate/outcomes.json", "baseline-observed.json",
        "candidate-observed.json", "evidence-template.json", "evidence.json",
        "label-rates.json", "replay.json", "demo.json",
    }
    assert json.loads(files["demo.json"]) == summary
    records = [json.loads(line) for line in files["messages.jsonl"].splitlines()]
    report = json.loads(files[summary["report"]])
    cases = report["reference_report"]["analysis"]["cases"]
    assert [record["id"] for record in records] == [case["id"] for case in cases]
    assert [record["label"] for record in records] == [case["original_label"] for case in cases]
    assert all(record["meta"]["synthetic"] and "not a real message" in record["text"]
               for record in records)
    template = json.loads(files["evidence-template.json"])
    assert all(row["judgments"] == ["unreviewed", "unreviewed"] for row in template["records"])
    admitted = load_label_evidence(output / "messages.jsonl", output / "evidence.json")
    assert admitted["allowed_labels"] == {case["id"]: case["allowed_labels"] for case in cases}
    assert admitted["review_coverage"] == report["reference_report"]["review_coverage"]
    assert admitted["review_coverage"]["unreviewed"] == 1
    assert admitted["review_coverage"]["disagreed"] == 1
    statuses = set()
    for name in ("baseline", "candidate"):
        pending = json.loads(files[f"{name}/outcomes.json"])["outcomes"]
        observed = json.loads(files[f"{name}-observed.json"])["outcomes"]
        assert len(pending) == len(observed) == 8
        assert all(row["status"] == "pending" and row["score"] is None
                   and row["error_code"] is None for row in pending)
        assert [(row["id"], row["trial"], row["text_sha256"]) for row in pending] == [
            (row["id"], row["trial"], row["text_sha256"]) for row in observed
        ]
        statuses.update(row["status"] for row in observed)
    assert statuses == {"scored", "pending", "abstained", "error"}


def test_deterministic_bytes_and_repeated_run_does_not_overwrite(artifact, tmp_path):
    first, summary = artifact
    before = snapshot(first)
    second = tmp_path / "second"
    assert demo.run(second) == summary
    assert snapshot(second) == before
    with pytest.raises(FileExistsError):
        demo.run(first)
    assert snapshot(first) == before


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_all_artifacts_private_with_permissive_umask(tmp_path):
    output = tmp_path / "private"
    previous = os.umask(0)
    try:
        demo.run(output)
    finally:
        os.umask(previous)
    for path in (output, *output.rglob("*")):
        assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)


@pytest.mark.parametrize("kind", ["directory", "file", "symlink", "dangling_symlink"])
def test_existing_output_entries_are_preserved(tmp_path, kind):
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


def test_missing_or_symlink_parent_does_not_create_output(tmp_path):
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
    "messages.jsonl", "baseline-observed.json", "candidate-observed.json", "evidence.json",
    "replay.json", "demo.json",
])
def test_direct_publications_never_replace_a_colliding_file(tmp_path, monkeypatch, filename):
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


def test_report_publication_does_not_replace_a_colliding_file(tmp_path, monkeypatch):
    output = tmp_path / "demo"
    original_write = demo.write_label_rates

    def collide(*args):
        demo._write_new(args[-1], b"existing private report\n")
        return original_write(*args)

    monkeypatch.setattr(demo, "write_label_rates", collide)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert (output / "label-rates.json").read_bytes() == b"existing private report\n"
    assert not (output / "replay.json").exists()
    assert not (output / "demo.json").exists()


def test_no_network_models_or_providers_used(tmp_path, monkeypatch):
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name.split(".")[0] in {
            "torch", "transformers", "inspect_ai", "openai", "anthropic", "huggingface_hub",
        } or name.startswith("lurebench.detectors"):
            pytest.fail("demo attempted a model or provider import")
        return original_import(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("demo attempted network access")

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert demo.run(tmp_path / "offline")["matches_replay"] is True


def test_failed_replay_is_not_published_as_success(tmp_path, monkeypatch):
    monkeypatch.setattr(demo, "verify_label_rates", lambda *args: {"matches_replay": False})
    output = tmp_path / "failed"
    with pytest.raises(ValueError, match="did not reproduce"):
        demo.run(output)
    assert (output / "label-rates.json").is_file()
    assert not (output / "replay.json").exists()
    assert not (output / "demo.json").exists()
    before = snapshot(output)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert snapshot(output) == before


def test_semantically_identical_bytes_are_not_exact_replay(artifact):
    output, summary = artifact
    report = json.loads((output / summary["report"]).read_bytes())
    reformatted = output / "reformatted.json"
    reformatted.write_bytes(json.dumps(report, indent=4).encode("utf-8"))
    before = snapshot(output)
    verification = verify_label_rates(*source_paths(output, summary), reformatted)
    assert verification["matches_replay"] is False
    assert snapshot(output) == before


def test_module_entrypoint_and_private_failure_output(tmp_path):
    output = tmp_path / "private-directory-name"
    command = [sys.executable, "-m", "scripts.run_label_rates_demo", "--out", str(output)]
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


@pytest.mark.parametrize("error_type", [ValueError, OSError])
def test_cli_does_not_print_exception_details(tmp_path, monkeypatch, capsys, error_type):
    def fail(output):
        raise error_type("sensitive details and /private/source/path")

    monkeypatch.setattr(demo, "run", fail)
    with pytest.raises(SystemExit) as error:
        demo.main(["--out", str(tmp_path / "unused")])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        f"label rates demo rejected ({error_type.__name__}); existing outputs retained\n"
    )
