"""A private review bundle must reproduce its sources, not merely its hashes."""
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from test_trial_slice_comparison import sources as sources

from lurebench import trial_review as review
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.trial_slice_comparison import SOURCE_NAMES, write_trial_slice_comparison


@pytest.fixture
def evidence(sources, tmp_path):
    report = tmp_path / "supplied-report.json"
    write_trial_slice_comparison(*sources, report)
    return (*sources, report)


def export(evidence, target):
    return review.export_trial_review(*evidence, target, include_private_source=True)


def snapshot(paths):
    return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}


def test_exact_portable_private_copy_and_read_only_replay(evidence, tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("review replay used the network")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    target = tmp_path / "bundle"
    original = snapshot(evidence)
    receipt = export(evidence, target)
    assert receipt["matches_replay"] and receipt["files"] == 9
    assert receipt["replayed_state"] == "incomplete"  # Matching evidence is not a performance pass.
    assert snapshot(evidence) == original
    assert set(p.name for p in target.iterdir()) == set(review.FILES) | {"manifest.json"}
    for source, name in zip(evidence, review.FILES, strict=True):
        assert (target / name).read_bytes() == source.read_bytes()
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in target.iterdir())
    before = snapshot(target.iterdir())
    assert review.verify_trial_review(target)["matches_replay"]
    assert before == snapshot(target.iterdir())
    # Relocation needs no original absolute paths; moving originals invalidates their old locations.
    relocated = tmp_path / "relocated"
    target.rename(relocated)
    for index, path in enumerate(evidence):
        path.rename(path.with_name(f"original-{index}.retained"))
    assert review.verify_trial_review(relocated)["matches_replay"]
    assert str(tmp_path).encode() not in (relocated / "manifest.json").read_bytes()
    assert str(tmp_path) not in json.dumps(receipt)


@pytest.mark.parametrize("acknowledgement", [False, None, 1, "yes"])
def test_export_requires_literal_explicit_private_source_acknowledgement(evidence, tmp_path, acknowledgement):
    target = tmp_path / "bundle"
    with pytest.raises(ValueError, match="acknowledge"):
        review.export_trial_review(*evidence, target, include_private_source=acknowledgement)
    assert not target.exists()


def test_mismatched_report_is_not_silently_repaired_or_exported(evidence, tmp_path):
    evidence[-1].write_bytes(evidence[-1].read_bytes() + b" ")
    before = snapshot(evidence)
    with pytest.raises(ValueError, match="exactly reproduce"):
        export(evidence, tmp_path / "bundle")
    assert not (tmp_path / "bundle").exists()
    assert snapshot(evidence) == before


@pytest.mark.parametrize("name", [*review.FILES, "manifest.json"])
def test_every_file_is_byte_bound(evidence, tmp_path, name):
    target = tmp_path / "bundle"
    export(evidence, target)
    changed = target / name
    changed.write_bytes(changed.read_bytes() + b"\n")
    if name in {"dataset.jsonl", "baseline-plan.json", "candidate-plan.json"}:
        with pytest.raises(ValueError):
            review.verify_trial_review(target)
    else:
        assert not review.verify_trial_review(target)["matches_replay"]


def test_rehashed_false_report_does_not_pass(evidence, tmp_path):
    target = tmp_path / "bundle"
    export(evidence, target)
    report = json.loads((target / "report.json").read_bytes())
    report["groups"][0]["case_changes"]["new_any_wrong_response"] = 0
    (target / "report.json").write_bytes(_json_bytes(report))
    raw = {name: (target / name).read_bytes() for name in review.FILES}
    (target / "manifest.json").write_bytes(_json_bytes(review._manifest(raw)))
    result = review.verify_trial_review(target)
    assert result["manifest_matches"] and not result["report_matches"] and not result["matches_replay"]


@pytest.mark.parametrize("mutation", ["extra", "missing", "symlink", "directory", "permissions", "root_permissions"])
def test_unsafe_or_ambiguous_bundle_layout_rejects(evidence, tmp_path, mutation):
    target = tmp_path / "bundle"
    export(evidence, target)
    child = target / "baseline-outcomes.json"
    if mutation == "extra":
        (target / "extra-secret.txt").write_text("private")
    elif mutation == "missing":
        child.rename(tmp_path / "retained-outcomes.json")
    elif mutation in {"symlink", "directory"}:
        child.rename(tmp_path / "retained-outcomes.json")
        if mutation == "symlink":
            child.symlink_to(tmp_path / "retained-outcomes.json")
        else:
            child.mkdir()
    else:
        if os.name != "posix":
            pytest.skip("POSIX mode-bit profile")
        (target if mutation == "root_permissions" else child).chmod(0o755 if mutation == "root_permissions" else 0o644)
    with pytest.raises((ValueError, OSError)):
        review.verify_trial_review(target)


def test_bounded_regular_reads_reject_fifo_and_oversize(evidence, tmp_path, monkeypatch):
    target = tmp_path / "bundle"
    export(evidence, target)
    monkeypatch.setattr(review, "LIMITS", (1, *review.LIMITS[1:]))
    with pytest.raises(ValueError, match="bounded size"):
        review.verify_trial_review(target)
    if os.name == "posix":
        path = target / "dataset.jsonl"
        path.rename(tmp_path / "retained-dataset.jsonl")
        os.mkfifo(path)
        with pytest.raises(ValueError, match="regular"):
            review.verify_trial_review(target)


def test_existing_outputs_are_never_overwritten(evidence, tmp_path):
    target = tmp_path / "bundle"
    export(evidence, target)
    before = snapshot(target.iterdir())
    with pytest.raises(FileExistsError):
        export(evidence, target)
    assert before == snapshot(target.iterdir())


def test_source_change_before_publication_leaves_no_bundle(evidence, tmp_path, monkeypatch):
    original = review._reconstruct
    def changed(raw):
        result = original(raw)
        evidence[3].write_bytes(evidence[3].read_bytes() + b"\n")
        return result
    monkeypatch.setattr(review, "_reconstruct", changed)
    with pytest.raises(ValueError, match="sources changed"):
        export(evidence, tmp_path / "bundle")
    assert not (tmp_path / "bundle").exists()


def test_failed_publication_is_private_and_has_no_completion_manifest(evidence, tmp_path, monkeypatch):
    original = review._write_new
    target = tmp_path / "bundle"
    def fail(path, raw):
        if path.parent == target and path.name == "candidate-plan.json":
            raise OSError("synthetic private failure")
        original(path, raw)
    monkeypatch.setattr(review, "_write_new", fail)
    with pytest.raises(OSError):
        export(evidence, target)
    assert target.exists() and not (target / "manifest.json").exists()
    with pytest.raises(ValueError):
        review.verify_trial_review(target)


def test_manifest_never_controls_paths_or_executes_content(evidence, tmp_path, monkeypatch):
    target = tmp_path / "bundle"
    export(evidence, target)
    (target / "manifest.json").write_text('{"files":{"../../secret":{"command":"run-me"}}}')
    original = review.read_regular_file
    def restricted(path, **kwargs):
        assert path.parent == target
        assert path.name in {*review.FILES, "manifest.json"}
        return original(path, **kwargs)
    monkeypatch.setattr(review, "read_regular_file", restricted)
    result = review.verify_trial_review(target)
    assert not result["manifest_matches"] and result["report_matches"]


def test_cli_roundtrip_mismatch_and_redacted_invalid_input(evidence, tmp_path, capsys):
    target = tmp_path / "bundle"
    flags = [value for name, path in zip(SOURCE_NAMES, evidence[:-1], strict=True)
             for value in ("--" + name.replace("_", "-"), str(path))]
    command = ["export-trial-review", *flags, "--report", str(evidence[-1]), "--out", str(target)]
    with pytest.raises(SystemExit) as caught:
        main(command)
    assert caught.value.code == 2 and not target.exists()
    capsys.readouterr()
    assert main([*command, "--include-private-source"]) == 0
    assert json.loads(capsys.readouterr().out)["replayed_state"] == "incomplete"
    assert main(["verify-trial-review", "--bundle", str(target)]) == 0
    capsys.readouterr()
    (target / "manifest.json").write_bytes(b"invalid JSON")
    assert main(["verify-trial-review", "--bundle", str(target)]) == 1
    capsys.readouterr()
    assert main(["verify-trial-review", "--bundle", str(tmp_path / "private-secret-name")]) == 2
    output = capsys.readouterr()
    assert "private-secret-name" not in output.out + output.err
    assert str(tmp_path) not in output.out + output.err


def test_packaged_manifest_shape_and_synthetic_demo(evidence, tmp_path):
    import jsonschema
    root = Path(__file__).parents[1]
    target = tmp_path / "bundle"
    export(evidence, target)
    schema = json.loads((root / "spec/trial-review-bundle-v1.schema.json").read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(json.loads((target / "manifest.json").read_bytes()), schema)
    result = subprocess.run([sys.executable, str(root / "scripts/run_trial_review_demo.py"),
                             "--out", str(tmp_path / "demo")], capture_output=True,
                            text=True, timeout=30, cwd=root)
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["synthetic"] and summary["provider_calls"] == 0
    assert summary["matches_replay"] and summary["study_state"] == "incomplete"
    assert review.verify_trial_review(tmp_path / "demo/review")["matches_replay"]


def test_same_evidence_exports_identical_manifest_without_path_dependence(evidence, tmp_path):
    left, right = tmp_path / "left", tmp_path / "right"
    first, second = export(evidence, left), export(evidence, right)
    assert first == second
    assert {p.name: p.read_bytes() for p in left.iterdir()} == {
        p.name: p.read_bytes() for p in right.iterdir()}


def test_changed_bundle_during_replay_is_not_accepted(evidence, tmp_path, monkeypatch):
    target = tmp_path / "bundle"
    export(evidence, target)
    original = review._reconstruct
    def changed(raw):
        result = original(raw)
        path = target / "manifest.json"
        path.write_bytes(path.read_bytes() + b" ")
        return result
    monkeypatch.setattr(review, "_reconstruct", changed)
    with pytest.raises(ValueError, match="changed during verification"):
        review.verify_trial_review(target)


@pytest.mark.parametrize("kind", ["root", "parent", "dangling_output"])
def test_directory_symlinks_are_rejected(evidence, tmp_path, kind):
    target = tmp_path / "bundle"
    export(evidence, target)
    alias = tmp_path / "alias"
    if kind == "root":
        alias.symlink_to(target, target_is_directory=True)
        with pytest.raises(ValueError):
            review.verify_trial_review(alias)
    elif kind == "parent":
        alias.symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(ValueError):
            review.verify_trial_review(alias / "bundle")
        with pytest.raises(ValueError):
            export(evidence, alias / "new-bundle")
        assert not (tmp_path / "new-bundle").exists()
    else:
        alias.symlink_to(tmp_path / "absent")
        with pytest.raises(FileExistsError):
            export(evidence, alias)
        assert alias.is_symlink() and not (tmp_path / "absent").exists()
