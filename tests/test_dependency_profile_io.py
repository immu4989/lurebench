"""Offline dependency-profile CLI, report publication and exact replay."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_dependency_profile.py"
SPEC = importlib.util.spec_from_file_location("dependency_profile", SCRIPT)
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)

REPOSITORY = "example/project"
PROJECT = b"""[project]
name = "example"
version = "1.0"
dependencies = ["base-lib"]

[project.optional-dependencies]
images = ["image-lib"]
preview = ["image-lib"]

[dependency-groups]
dev = ["image-lib"]
"""
LOCK = b"""[[package]]
name = "example"
version = "1.0"
source = {editable = "."}

[[package]]
name = "base-lib"
version = "2.0.0"
source = {registry = "https://pypi.org/simple"}

[[package]]
name = "image-lib"
version = "1.0.0"
source = {registry = "https://pypi.org/simple"}
"""
CORE = b"Base_Lib==2.0.0\n"
WITH_IMAGES = CORE + b"Image_Lib==1.0.0\n"
SOURCES = ("pyproject.toml", "uv.lock", "alerts.json")
PRIVATE = "private-input-marker"


def alert(number, name, affected="<2"):
    package = {"name": name, "ecosystem": "pip"}
    return {
        "number": number,
        "state": "open",
        "html_url": f"https://github.com/{REPOSITORY}/security/dependabot/{number}",
        "dependency": {"package": package, "manifest_path": "uv.lock"},
        "security_advisory": {
            "ghsa_id": "GHSA-4j2p-28q2-5m79", "severity": "high", "withdrawn_at": None,
        },
        "security_vulnerability": {
            "package": package, "vulnerable_version_range": affected, "first_patched_version": None,
        },
    }


@pytest.fixture
def cli(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("profile I/O tests must never start a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    export = Mock(return_value=CORE)
    monkeypatch.setattr(profile, "_export", export)
    (tmp_path / "pyproject.toml").write_bytes(PROJECT)
    (tmp_path / "uv.lock").write_bytes(LOCK)
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([alert(1, "Base_Lib"), alert(2, "Image_Lib")]))
    args = [
        "--root", str(tmp_path), "--repository", REPOSITORY,
        "--alerts", str(alerts), "--uv", sys.executable,
    ]
    return args, tmp_path / "report.json", export


def snapshot(root):
    return {path.name: path.read_bytes() for path in root.iterdir()}


@pytest.mark.parametrize("extras,requirements,status,code", [
    ([], CORE, "no_reported_profile_matches", 0),
    (["preview", "images"], WITH_IMAGES, "affected", 1),
])
def test_private_report_and_exact_replay(cli, extras, requirements, status, code):
    args, report, export = cli
    export.return_value = requirements
    for extra in extras:
        args.extend(["--extra", extra])
    assert profile.main([*args, "--out", str(report)]) == code
    if os.name == "posix":
        assert report.stat().st_mode & 0o077 == 0

    result = json.loads(report.read_bytes())
    assert result["schema"] == "lure-dependency-profile-v1"
    assert result["repository"] == REPOSITORY
    assert result["extras"] == sorted(extras)
    assert result["status"] == status
    assert result["inventory"]["selected_count"] == (2 if extras else 1)
    assert result["lock_comparison"]["status"] == "affected"
    assert result["alerts"][1]["status"] == ("affected" if extras else "not_selected")

    before = snapshot(report.parent)
    assert profile.main([*args, "--verify", str(report)]) == code
    assert snapshot(report.parent) == before
    assert export.call_count == 2
    for call in export.call_args_list:
        project_raw, lock_raw, selected, uv = call.args
        assert (project_raw, lock_raw) == (PROJECT, LOCK)
        assert list(selected) == sorted(extras)
        assert Path(uv).samefile(sys.executable)


@pytest.mark.parametrize("alerts,affected,unknown", [
    ([], 0, 0),
    ([alert(1, "base-lib", "<3"), alert(2, "base-lib", "unsupported")], 1, 1),
])
def test_incomplete_report_replays_successfully(cli, alerts, affected, unknown, capsys):
    args, report, _ = cli
    (report.parent / "alerts.json").write_text(json.dumps(alerts))
    assert profile.main([*args, "--out", str(report)]) == 2
    result = json.loads(report.read_bytes())
    assert result["status"] == "incomplete"
    assert result["counts"]["affected"] == affected
    assert result["counts"]["not_evaluated"] == unknown
    capsys.readouterr()
    assert profile.main([*args, "--verify", str(report)]) == 2
    # A verification error would also exit 2, but without a report summary.
    assert json.loads(capsys.readouterr().out)["status"] == "incomplete"


@pytest.mark.parametrize("name", [*SOURCES, "report.json"])
def test_replay_requires_exact_bytes_and_never_repairs_changes(cli, name):
    args, report, _ = cli
    assert profile.main([*args, "--out", str(report)]) == 0
    path = report.parent / name
    path.write_bytes(path.read_bytes() + b"\n")  # Same JSON/TOML value, different bytes.
    before = snapshot(report.parent)
    assert profile.main([*args, "--verify", str(report)]) == 2
    assert snapshot(report.parent) == before


def test_replay_binds_export_bytes_even_with_identical_pins(cli):
    args, report, export = cli
    assert profile.main([*args, "--out", str(report)]) == 0
    before = report.read_bytes()
    export.return_value = CORE + b"\n"
    assert profile.main([*args, "--verify", str(report)]) == 2
    assert report.read_bytes() == before


def test_replay_binds_extras_even_with_identical_pins(cli):
    args, report, export = cli
    export.return_value = WITH_IMAGES
    assert profile.main([*args, "--extra", "images", "--out", str(report)]) == 1
    before = report.read_bytes()
    assert profile.main([*args, "--extra", "preview", "--verify", str(report)]) == 2
    assert report.read_bytes() == before


def test_existing_output_is_never_replaced(cli):
    args, report, _ = cli
    report.write_bytes(b"already here")
    assert profile.main([*args, "--out", str(report)]) == 2
    assert report.read_bytes() == b"already here"


@pytest.mark.parametrize("name", [*SOURCES, "report.json"])
def test_symlink_inputs_and_reports_are_refused(cli, name):
    args, report, _ = cli
    path = report.parent / name
    if path == report:
        assert profile.main([*args, "--out", str(report)]) == 0
    target = path.rename(path.with_suffix(".original"))
    before = target.read_bytes()
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    if path == report:
        assert profile.main([*args, "--verify", str(report)]) == 2
    assert profile.main([*args, "--out", str(report)]) == 2
    assert path.is_symlink() and target.read_bytes() == before
    if path != report:
        assert not report.exists()


@pytest.mark.parametrize("mode,name", [
    *(("--out", name) for name in SOURCES),
    *(("--verify", name) for name in (*SOURCES, "report.json")),
])
def test_changes_during_export_invalidate_the_operation(cli, mode, name):
    args, report, export = cli
    path = report.parent / name
    if mode == "--verify":
        assert profile.main([*args, "--out", str(report)]) == 0
    expected = snapshot(report.parent)
    expected[name] += b"\n"

    def change(project_raw, lock_raw, extras, uv):
        path.write_bytes(expected[name])
        return CORE

    export.side_effect = change
    assert profile.main([*args, mode, str(report)]) == 2
    assert snapshot(report.parent) == expected


@pytest.mark.parametrize("failure", ["snapshot", "export", "requirements", "option"])
def test_errors_are_bounded_and_do_not_disclose_inputs(cli, capsys, failure):
    args, report, export = cli
    sensitive = PRIVATE + "x" * 8192
    if failure == "snapshot":
        (report.parent / "alerts.json").write_text(json.dumps([alert(1, sensitive)]))
    elif failure == "export":
        export.side_effect = subprocess.CalledProcessError(1, [sensitive], stderr=sensitive)
    elif failure == "requirements":
        export.return_value = sensitive.encode()
    else:
        args.append("--" + sensitive)
    assert profile.main([*args, "--out", str(report)]) == 2
    assert not report.exists()
    captured = capsys.readouterr()
    assert not captured.out
    assert 0 < len(captured.err) <= 1024
    assert PRIVATE not in captured.err
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("flag", [
    "--root", "--repository", "--alerts", "--uv", "--out", "--verify",
])
def test_duplicate_singleton_flags_are_rejected(cli, flag):
    args, report, _ = cli
    if flag == "--verify":
        assert profile.main([*args, "--out", str(report)]) == 0
        args.extend(["--verify", str(report)])
    else:
        args.extend(["--out", str(report)])
    value = args[args.index(flag) + 1]
    before = snapshot(report.parent)
    assert profile.main([*args, f"{flag}={value}"]) == 2
    assert snapshot(report.parent) == before


@pytest.mark.parametrize("options", [
    ["--extra", "images", "--extra", "images"],
    ["--extra", "dev"],
    ["--group", "dev"],
    ["--extr", "images"],
])
def test_invalid_profile_options_do_not_publish(cli, options):
    args, report, export = cli
    export.return_value = WITH_IMAGES
    assert profile.main([*args, *options, "--out", str(report)]) == 2
    export.assert_not_called()
    assert not report.exists()


def test_exactly_one_unabbreviated_report_mode_is_required(cli):
    args, report, export = cli
    assert profile.main(args) == 2
    assert profile.main([*args, "--ou", str(report)]) == 2
    assert profile.main([*args, "--out", str(report), "--verify", str(report)]) == 2
    export.assert_not_called()
    assert not report.exists()
