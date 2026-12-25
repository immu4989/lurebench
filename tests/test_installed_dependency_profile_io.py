"""Offline CLI publication and exact replay of retained pip inspect evidence."""

import hashlib
import json
import os

import pytest
from packaging.markers import default_environment
from test_dependency_profile_io import CORE, WITH_IMAGES, alert, profile, snapshot
from test_dependency_profile_io import cli as cli
from test_installed_dependency_profile import PRIVATE, URL, distribution


@pytest.fixture
def installed_cli(cli):
    # Reuse the profile CLI's mocked _export and ban on starting subprocesses.
    args, report, export = cli
    inspect = report.parent / f"{PRIVATE}.json"
    project = distribution("Example", "1.0")
    project["direct_url"] = {"url": URL, "dir_info": {}}
    inspect.write_text(json.dumps({
        "version": "1", "pip_version": "25.2", "environment": default_environment(),
        "installed": [project, distribution("Base.Lib", "2.0.0")],
    }))
    return [*args, "--inspect", str(inspect)], report, export, inspect


@pytest.mark.parametrize("case,status,code,affected", [
    ("core", "matches_profile", 0, 0),
    ("images", "affected", 1, 1),
    ("mismatch", "drift", 1, 1),
    ("editable", "drift", 1, 0),
    ("unassessed", "incomplete", 2, 1),
])
def test_publish_and_replay(installed_cli, capsys, case, status, code, affected):
    args, report, export, inspect = installed_cli
    data = json.loads(inspect.read_bytes())
    if case == "images":
        args.extend(["--extra", "images"])
        export.return_value = WITH_IMAGES
        data["installed"].append(distribution("Image_Lib", "1.0"))
    elif case in ("mismatch", "unassessed"):
        # The observed version, unlike the selected pin, matches the first alert.
        data["installed"][1]["metadata"]["version"] = "1.5.0"
        if case == "unassessed":
            alerts = [alert(1, "base-lib"), alert(2, "base-lib", "unsupported")]
            (report.parent / "alerts.json").write_text(json.dumps(alerts))
    elif case == "editable":
        data["installed"][0]["direct_url"]["dir_info"]["editable"] = True
    inspect.write_text(json.dumps(data))

    assert profile.main([*args, "--out", str(report)]) == code
    if os.name == "posix":
        assert report.stat().st_mode & 0o077 == 0
    raw = report.read_bytes()
    assert PRIVATE.encode() not in raw
    result = json.loads(raw)
    assert result["schema"] == "lure-installed-profile-v1"
    assert result["status"] == status
    assert result["inspect_sha256"] == hashlib.sha256(inspect.read_bytes()).hexdigest()
    assert result["profile"]["schema"] == "lure-dependency-profile-v1"
    assert result["profile"]["extras"] == (["images"] if case == "images" else [])
    assert result["alert_counts"]["affected"] == affected
    if case in ("mismatch", "unassessed"):
        assert result["counts"]["version_mismatch"] == 1
        assert result["alerts"][0]["installed_version"] == "1.5"
    if case == "editable":
        assert result["counts"]["source_review"] == 1

    before = snapshot(report.parent)
    published = capsys.readouterr()
    assert profile.main([*args, "--verify", str(report)]) == code
    assert snapshot(report.parent) == before
    assert export.call_count == 2
    for captured in (published, capsys.readouterr()):
        # Even an incomplete report (exit 2) must replay with a real summary.
        assert not captured.err
        assert PRIVATE not in captured.out
        summary = json.loads(captured.out)
        assert summary["status"] == status
        assert summary["counts"] == result["counts"]
        assert summary["alert_counts"] == result["alert_counts"]
        assert summary["profile_status"] == result["profile"]["status"]


@pytest.mark.parametrize("change", ["description", "inspect", "export", "report"])
def test_replay_binds_exact_bytes_without_repair(installed_cli, change):
    args, report, export, inspect = installed_cli
    assert profile.main([*args, "--out", str(report)]) == 0
    if change == "description":
        data = json.loads(inspect.read_bytes())
        data["installed"][0]["metadata"]["description"] = "changed but still omitted"
        inspect.write_text(json.dumps(data))
    elif change == "export":
        export.return_value = CORE + b"\n"
    else:
        path = inspect if change == "inspect" else report
        path.write_bytes(path.read_bytes() + b"\n")
    before = snapshot(report.parent)
    assert profile.main([*args, "--verify", str(report)]) == 2
    assert snapshot(report.parent) == before


@pytest.mark.parametrize("mode", ["--out", "--verify"])
def test_inspect_changed_during_export(installed_cli, mode):
    args, report, export, inspect = installed_cli
    if mode == "--verify":
        assert profile.main([*args, "--out", str(report)]) == 0
    expected = snapshot(report.parent)
    expected[inspect.name] += b"\n"

    def change(*args):
        inspect.write_bytes(expected[inspect.name])
        return CORE

    export.side_effect = change
    assert profile.main([*args, mode, str(report)]) == 2
    assert snapshot(report.parent) == expected


def test_duplicate_inspect_rejected_before_export(installed_cli, capsys):
    args, report, export, inspect = installed_cli
    assert profile.main([*args, f"--inspect={inspect}", "--out", str(report)]) == 2
    export.assert_not_called()
    assert PRIVATE not in capsys.readouterr().err
    assert not report.exists()


@pytest.mark.parametrize("invalid", [
    "missing", "directory", "symlink", "json", "format", "environment", "metadata", "direct_url",
])
def test_invalid_inspect_is_private_and_never_published(installed_cli, capsys, invalid):
    args, report, _, inspect = installed_cli
    data = json.loads(inspect.read_bytes())
    original = inspect.read_bytes()
    if invalid in ("missing", "directory", "symlink"):
        target = inspect.rename(inspect.with_suffix(".original"))
        if invalid == "directory":
            inspect.mkdir()
        elif invalid == "symlink":
            try:
                inspect.symlink_to(target)
            except (OSError, NotImplementedError):
                pytest.skip("symlinks unavailable")
    elif invalid == "json":
        inspect.write_text(PRIVATE + "x" * 8192)
    else:
        if invalid == "format":
            data["version"] = 1
        elif invalid == "environment":
            data["environment"]["sys_platform"] = PRIVATE
        elif invalid == "metadata":
            data["installed"][0]["metadata"]["version"] = PRIVATE + "x" * 8192
        else:
            data["installed"][0]["direct_url"]["dir_info"]["editable"] = PRIVATE
        inspect.write_text(json.dumps(data))

    assert profile.main([*args, "--out", str(report)]) == 2
    assert not report.exists()
    if invalid == "symlink":
        assert inspect.is_symlink() and inspect.read_bytes() == original
    captured = capsys.readouterr()
    assert not captured.out
    assert 0 < len(captured.err) <= 1024
    assert PRIVATE not in captured.err
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("destination", ["existing", "inspect"])
def test_output_never_overwrites_existing_files(installed_cli, destination):
    args, report, _, inspect = installed_cli
    report.write_bytes(b"retained report")
    before = snapshot(report.parent)
    output = report if destination == "existing" else inspect
    assert profile.main([*args, "--out", str(output)]) == 2
    assert snapshot(report.parent) == before
