"""Offline private review tutorial: replay after relocation, then change only copies."""

import json
import os
import re
import socket
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from lurebench import label_review
from scripts import run_label_review_demo as demo

ROOT = Path(__file__).resolve().parents[1]
KINDS = {"sensitivity": 5, "rates": 4}
FILES = {
    "dataset.jsonl", "baseline-plan.json", "baseline-outcomes.json",
    "candidate-plan.json", "candidate-outcomes.json", "evidence.json",
    "report.json", "manifest.json",
}


def snapshot(root):
    return {path.relative_to(root): (path.read_bytes(), path.stat().st_mtime_ns)
            for path in root.rglob("*") if path.is_file()}


def assert_private(root):
    if os.name == "posix":
        for path in (root, *root.rglob("*")):
            assert path.stat().st_mode & 0o777 == (0o700 if path.is_dir() else 0o600)


def test_replay_after_removing_originals_and_mismatch_only_on_copies(tmp_path, monkeypatch):
    output = tmp_path / "private"
    originals = set()
    exported = {}
    retained = {}
    disposable = {}

    def capture_export(*paths, kind, include_private_source):
        assert include_private_source is True
        receipt = label_review.export_label_review(*paths, kind=kind, include_private_source=True)
        originals.update(paths)
        staged = paths[-1]
        assert_private(staged.parent)
        assert {p.name for p in staged.iterdir()} == FILES
        exported[kind] = {p.name: p.read_bytes() for p in staged.iterdir()}
        return receipt

    def observe_replay(bundle, *, kind):
        assert originals and not any(path.exists() for path in originals)
        assert {p.name for p in bundle.iterdir()} == FILES
        expected = exported[kind].copy()
        if bundle == output / kind:
            retained[kind] = snapshot(bundle)
        else:
            assert not bundle.is_relative_to(output)
            disposable[kind] = bundle
            assert_private(bundle.parent)
            expected["report.json"] += b" "
        assert {p.name: p.read_bytes() for p in bundle.iterdir()} == expected
        result = label_review.verify_label_review(bundle, kind=kind)
        for flag in ("matches_replay", "report_matches", "manifest_matches"):
            assert result[flag] is (bundle == output / kind)
        return result

    def offline(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket.socket, "connect", offline)
    monkeypatch.setattr(demo, "export_label_review", capture_export)
    monkeypatch.setattr(demo, "verify_label_review", observe_replay)
    previous = os.umask(0)
    try:
        summary = demo.run(output)
    finally:
        os.umask(previous)
    assert_private(output)
    assert {p.name for p in output.iterdir()} == {*KINDS, "demo.json"}
    assert exported.keys() == retained.keys() == disposable.keys() == KINDS.keys()
    assert all(not path.exists() for path in disposable.values())
    assert json.loads((output / "demo.json").read_bytes()) == summary
    assert summary["schema"] == "lurebench-label-review-demo-v1"
    assert summary["synthetic"] is summary["matches_replay"] is True
    assert summary["provider_calls"] == 0
    assert summary["bundles"] == {
        kind: {"bundle": kind, "files": 8, "matches_replay": True, "copy_mismatch_detected": True}
        for kind in KINDS
    }
    for kind, records in KINDS.items():
        bundle = output / kind
        result = label_review.verify_label_review(bundle, kind=kind)
        assert result["matches_replay"] and result["records"] == records
        assert result["trials_per_record"] == 2
        assert snapshot(bundle) == retained[kind]


def unpack_python_sources(tmp_path, monkeypatch):
    # Use only the already installed backend, with no dependency resolution.
    backend = pytest.importorskip("hatchling.build", reason="local sdist build needs Hatchling")
    monkeypatch.chdir(ROOT)
    archive = tmp_path / backend.build_sdist(str(tmp_path))
    root = tmp_path / archive.name.removesuffix(".tar.gz")
    prefixes = (f"{root.name}/lurebench/", f"{root.name}/scripts/")
    with tarfile.open(archive, "r:gz") as sdist:
        for member in sdist:
            if (member.isfile() and member.name.startswith(prefixes)
                    and member.name.endswith(".py")):
                sdist.extract(member, tmp_path, filter="data")
    return root


@pytest.mark.parametrize("unpacked", [False, True], ids=["checkout", "sdist"])
def test_script_and_module_without_site_packages(tmp_path, monkeypatch, unpacked):
    root = unpack_python_sources(tmp_path, monkeypatch) if unpacked else ROOT
    # Ignore PYTHONPATH and editable installs; launch the script outside the source tree.
    script = root / "scripts/run_label_review_demo.py"
    commands = (
        (tmp_path, [sys.executable, "-I", "-S", str(script)]),
        (root, [sys.executable, "-E", "-S", "-m", "scripts.run_label_review_demo"]),
    )
    results = []
    for index, (cwd, command) in enumerate(commands):
        output = tmp_path / f"private-location-{index}"
        command.extend(["--out", str(output)])
        completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=30)
        assert completed.returncode == 0, completed.stderr
        assert completed.stderr == ""
        assert json.loads(completed.stdout) == json.loads((output / "demo.json").read_bytes())
        assert output.name not in completed.stdout
        assert "synthetic-" not in completed.stdout and "not a real message" not in completed.stdout
        assert not re.search(r"[0-9a-f]{64}", completed.stdout)
        before = snapshot(output)
        results.append({path: raw for path, (raw, _) in before.items()})
        retry = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=30)
        assert retry.returncode == 2 and retry.stdout == ""
        assert retry.stderr == "label review demo rejected; existing outputs retained\n"
        assert snapshot(output) == before
    assert results[0] == results[1]


def test_reject_unsafe_or_existing_paths(tmp_path):
    existing = tmp_path / "file"
    existing.write_bytes(b"keep")
    directory = tmp_path / "directory"
    directory.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(directory, target_is_directory=True)
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "absent")
    for output in (existing, directory, alias, dangling):
        with pytest.raises(FileExistsError):
            demo.run(output)
    with pytest.raises(ValueError):
        demo.run(alias / "child")
    with pytest.raises(FileNotFoundError):
        demo.run(tmp_path / "missing" / "child")
    assert existing.read_bytes() == b"keep" and not list(directory.iterdir())
    assert alias.readlink() == directory and dangling.readlink() == tmp_path / "absent"
    assert not (tmp_path / "missing").exists()


@pytest.mark.parametrize("relative", [
    "sensitivity/report.json", "rates/manifest.json", "demo.json",
])
def test_publication_never_replaces_collisions(tmp_path, monkeypatch, relative):
    output = tmp_path / "new"
    target = output / relative
    write = demo._write_new

    def collide(path, raw):
        if path == target:
            write(path, b"keep")
        write(path, raw)

    monkeypatch.setattr(demo, "_write_new", collide)
    with pytest.raises(FileExistsError):
        demo.run(output)
    assert target.read_bytes() == b"keep"
    if relative != "demo.json":
        assert not (output / "demo.json").exists()


@pytest.mark.parametrize("failure", ["replay", "substituted_manifest", "undetected_change"])
def test_no_success_summary_when_checks_fail(tmp_path, monkeypatch, failure):
    output = tmp_path / "failed"

    def fail_check(bundle, *, kind):
        result = label_review.verify_label_review(bundle, kind=kind)
        if bundle == output / "rates":
            if failure == "replay":
                result["matches_replay"] = False
            elif failure == "substituted_manifest":
                result["manifest_sha256"] = "0" * 64
        elif kind == "rates" and failure == "undetected_change":
            result["matches_replay"] = True
        return result

    monkeypatch.setattr(demo, "verify_label_review", fail_check)
    with pytest.raises(ValueError):
        demo.run(output)
    assert not (output / "demo.json").exists()
    for kind in KINDS:
        assert label_review.verify_label_review(output / kind, kind=kind)["matches_replay"]


@pytest.mark.parametrize("extra", [[], ["--out", "private-name"], ["--unknown", "private-name"]])
def test_cli_redacts_parser_and_runtime_errors(tmp_path, monkeypatch, capsys, extra):
    def fail(output):
        assert not extra
        raise OSError("private-name: sensitive source details")

    monkeypatch.setattr(demo, "run", fail)
    with pytest.raises(SystemExit) as error:
        demo.main(["--out", str(tmp_path / "private-name"), *extra])
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private-name" not in captured.err and "sensitive" not in captured.err
    assert "Traceback" not in captured.err
