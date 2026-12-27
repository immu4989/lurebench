"""Offline CLI publication and exact replay of retained pip inspect evidence."""

import hashlib
import json
import os

import pytest
from packaging.markers import default_environment
from test_dependency_profile_io import CORE, PROJECT, WITH_IMAGES, alert, profile, snapshot
from test_dependency_profile_io import cli as cli
from test_installed_dependency_profile import PRIVATE, URL, distribution

REQUIRES_DIST = ["base-lib", 'image-lib; extra == "images"', 'image-lib; extra == "preview"']
MATCH = {"requires_python": True, "provides_extra": True, "requires_dist": True}
LEGACY = "--legacy-inspect-v1"


@pytest.fixture
def installed_cli(cli):
    # Reuse the profile CLI's mocked _export and ban on starting subprocesses.
    args, report, export = cli
    inspect = report.parent / f"{PRIVATE}.json"
    project = distribution("Example", "1.0")
    # The static project declares both extras even for a core-only installation.
    project["metadata"].update(provides_extra=["images", "preview"], requires_dist=REQUIRES_DIST)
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
    ("missing_root", "drift", 1, 0),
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
    elif case == "missing_root":
        data["installed"].pop(0)
    inspect.write_text(json.dumps(data))

    assert profile.main([*args, "--out", str(report)]) == code
    if os.name == "posix":
        assert report.stat().st_mode & 0o077 == 0
    raw = report.read_bytes()
    assert PRIVATE.encode() not in raw
    result = json.loads(raw)
    assert result["schema"] == "lure-installed-profile-v2"
    if case == "missing_root":
        assert result["counts"]["missing"] == 1
        assert result["project_metadata"] == {
            "status": "missing", "checks": dict.fromkeys(MATCH, False),
        }
    else:
        assert result["project_metadata"] == {"status": "match", "checks": MATCH}
    assert all(isinstance(value, bool) for value in result["project_metadata"]["checks"].values())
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
        assert summary["project_metadata"] == result["project_metadata"]
        assert "legacy_inspect_v1" not in summary


def assert_private(text):
    for private in (PRIVATE, ">=3.8", "image-lib;", "preview"):
        assert private not in text


def assert_rejected(args, root, capsys):
    before = snapshot(root)
    assert profile.main(args) == 2
    assert snapshot(root) == before
    captured = capsys.readouterr()
    assert not captured.out
    assert 0 < len(captured.err) <= 1024
    assert_private(captured.err)
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("status,code", [("drift", 1), ("incomplete", 2)])
@pytest.mark.parametrize("field,value", [
    ("requires_python", ">=3.8"),
    ("provides_extra", ["images"]),
    ("requires_dist", [*REQUIRES_DIST[:-1], f'{PRIVATE}>=7; extra == "preview"']),
    ("requires_dist", [*REQUIRES_DIST, "base-lib"]),
])
def test_same_version_metadata_drift(installed_cli, capsys, field, value, status, code):
    args, report, _, inspect = installed_cli
    if status == "incomplete":
        (report.parent / "alerts.json").write_text("[]")
    assert profile.main([*args, "--out", str(report)]) == (2 if status == "incomplete" else 0)
    original = json.loads(report.read_bytes())
    assert original["project_metadata"] == {"status": "match", "checks": MATCH}
    capsys.readouterr()
    data = json.loads(inspect.read_bytes())
    data["installed"][0]["metadata"][field] = value
    inspect.write_text(json.dumps(data))
    assert_rejected([*args, "--verify", str(report)], report.parent, capsys)

    changed = report.with_name("changed.json")
    assert profile.main([*args, "--out", str(changed)]) == code
    raw = changed.read_text()
    assert_private(raw)
    result = json.loads(raw)
    assert result["schema"] == "lure-installed-profile-v2"
    assert result["status"] == status
    assert result["project_metadata"] == {"status": "drift", "checks": {**MATCH, field: False}}
    assert result["project_metadata"]["checks"][field] is False
    for key in ("profile", "packages", "counts", "alerts", "alert_counts"):
        assert result[key] == original[key]
    before = snapshot(report.parent)
    published = capsys.readouterr()
    assert profile.main([*args, "--verify", str(changed)]) == code
    assert snapshot(report.parent) == before
    for captured in (published, capsys.readouterr()):
        assert not captured.err
        assert_private(captured.out)
        summary = json.loads(captured.out)
        assert summary["status"] == status
        assert summary["project_metadata"] == result["project_metadata"]


def test_legacy_replay_requires_explicit_opt_in_and_exact_v1_bytes(installed_cli, capsys):
    args, report, _, inspect = installed_cli
    # The same versions matched in v1 even with missing dependency declarations.
    data = json.loads(inspect.read_bytes())
    del data["installed"][0]["metadata"]["requires_dist"]
    inspect.write_text(json.dumps(data))
    assert profile.main([*args, "--out", str(report)]) == 1
    current = json.loads(report.read_bytes())
    assert current["schema"] == "lure-installed-profile-v2"
    assert current["status"] == "drift"
    assert current["project_metadata"]["checks"]["requires_dist"] is False
    capsys.readouterr()

    installed = profile._sibling("installed_dependency_profile")
    legacy = installed.compare_installation(
        PROJECT, current["profile"], inspect.read_bytes(), legacy=True,
    )
    assert legacy["schema"] == "lure-installed-profile-v1"
    assert legacy["status"] == "matches_profile"
    assert "project_metadata" not in legacy
    retained = report.with_name("retained-v1.json")
    retained.write_bytes(profile.alerts._encode(legacy))
    assert PRIVATE not in retained.read_text()

    verify = [*args, "--verify", str(retained)]
    assert_rejected(verify, report.parent, capsys)
    assert_rejected([LEGACY, LEGACY, *verify], report.parent, capsys)
    assert_rejected([LEGACY, *args, "--verify", str(report)], report.parent, capsys)
    before = snapshot(report.parent)
    assert profile.main([LEGACY, *verify]) == 0
    assert snapshot(report.parent) == before
    captured = capsys.readouterr()
    assert not captured.err
    assert PRIVATE not in captured.out
    summary = json.loads(captured.out)
    assert summary["status"] == legacy["status"]
    assert summary["legacy_inspect_v1"] is True
    assert "project_metadata" not in summary

    retained.write_bytes(retained.read_bytes() + b"\n")
    assert_rejected([LEGACY, *verify], report.parent, capsys)


def test_legacy_cannot_publish_or_verify_without_inspect(cli, installed_cli, capsys):
    plain, report, export = cli
    args, _, _, _ = installed_cli
    for options in (plain, args):
        assert_rejected([LEGACY, *options, "--out", str(report)], report.parent, capsys)
    export.assert_not_called()
    assert profile.main([*plain, "--out", str(report)]) == 0
    assert json.loads(report.read_bytes())["schema"] == "lure-dependency-profile-v1"
    capsys.readouterr()
    assert_rejected([LEGACY, *plain, "--verify", str(report)], report.parent, capsys)
    export.assert_called_once()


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
    "requires_python", "provides_extra", "requires_dist",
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
        elif invalid == "requires_python":
            data["installed"][0]["metadata"]["requires_python"] = f">={PRIVATE}"
        elif invalid == "provides_extra":
            data["installed"][0]["metadata"]["provides_extra"] = [f"{PRIVATE}!"]
        elif invalid == "requires_dist":
            data["installed"][0]["metadata"]["requires_dist"] = [f"base-lib @ {URL}"]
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
