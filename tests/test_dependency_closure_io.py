"""Offline CLI coverage for opt-in installed dependency closure and exact replay."""

import hashlib
import json
import os

import pytest
from test_dependency_profile_io import PROJECT, WITH_IMAGES, alert, profile, snapshot
from test_dependency_profile_io import cli as cli
from test_installed_dependency_profile import PRIVATE, URL, distribution
from test_installed_dependency_profile_io import LEGACY, MATCH, assert_private, assert_rejected
from test_installed_dependency_profile_io import installed_cli as installed_cli

CLOSURE = "--check-closure"


def publish_and_replay(args, report, capsys, code):
    assert profile.main([*args, "--out", str(report)]) == code
    if os.name == "posix":
        assert report.stat().st_mode & 0o077 == 0
    raw = report.read_text()
    assert_private(raw)
    published = capsys.readouterr()
    before = snapshot(report.parent)
    assert profile.main([*args, "--verify", str(report)]) == code
    assert snapshot(report.parent) == before
    assert capsys.readouterr() == published
    # Incomplete reports also exit 2, but always produce a summary, not an error.
    assert not published.err
    assert_private(published.out)
    return json.loads(raw), json.loads(published.out)


@pytest.mark.parametrize("ranges,previous,status,code,affected", [
    (["<2"], "matches_profile", "drift", 1, 0),
    (["<3"], "affected", "drift", 1, 1),
    (["<3", "unsupported"], "incomplete", "incomplete", 2, 1),
])
def test_transitive_drift_preserves_v2_evidence(
    installed_cli, capsys, ranges, previous, status, code, affected,
):
    args, report, _, inspect = installed_cli
    alerts = [alert(i, "base-lib", value) for i, value in enumerate(ranges, 1)]
    (report.parent / "alerts.json").write_text(json.dumps(alerts))
    data = json.loads(inspect.read_bytes())
    # The absent target is private. Only its installed declarer may appear in issues.
    data["installed"][1]["metadata"]["requires_dist"] = [f"{PRIVATE}>=7.8.9"]
    inspect.write_text(json.dumps(data))

    v2, old_summary = publish_and_replay(
        args, report.with_name("v2.json"), capsys, profile.EXITS[previous],
    )
    assert v2["schema"] == "lure-installed-profile-v2"
    assert v2["status"] == old_summary["status"] == previous
    assert "closure" not in v2 and "closure" not in old_summary
    assert v2["counts"]["match"] == 2
    assert v2["project_metadata"] == {"status": "match", "checks": MATCH}
    assert v2["alert_counts"]["affected"] == affected
    assert v2["inspect_sha256"] == hashlib.sha256(inspect.read_bytes()).hexdigest()

    result, summary = publish_and_replay([*args, CLOSURE], report, capsys, code)
    closure = {
        "status": "drift", "counts": {"reachable": 2, "active_requirements": 2, "issues": 1},
    }
    assert summary == {**old_summary, "status": status, "closure": closure}
    # V3 supersedes the v2 root-only scope warning, not the shared caveats.
    root_only = "root_dependency_declarations_only_not_build_or_transitive_metadata"
    assert root_only in v2["limitations"]
    assert root_only not in result["limitations"]
    assert set(v2["limitations"]) - {root_only} <= set(result["limitations"])
    assert any("closure" in note and "installed_bytes" in note for note in result["limitations"])
    assert result == {
        **v2, "schema": "lure-installed-profile-v3", "status": status,
        "limitations": result["limitations"],
        "closure": {**closure, "issues": [{"package": "base-lib", "kind": "missing_requirement"}]},
    }


@pytest.mark.parametrize("case,status,code,reachable,active", [
    ("core", "matches_profile", 0, 2, 1),
    ("images", "affected", 1, 3, 2),
    ("root", "drift", 1, 3, 3),
    ("editable", "drift", 1, 3, 2),
    ("version", "drift", 1, 3, 2),
])
def test_matching_closure_keeps_other_findings(
    installed_cli, capsys, case, status, code, reachable, active,
):
    args, report, export, inspect = installed_cli
    data = json.loads(inspect.read_bytes())
    if case != "core":
        args.extend(["--extra", "images"])
        export.return_value = WITH_IMAGES
        data["installed"].append(distribution("Image_Lib", "1.0"))
    root = data["installed"][0]
    if case == "root":
        # The installed root has an extra satisfied clause absent from the project.
        root["metadata"]["requires_dist"].append("base-lib>=2")
    elif case == "editable":
        root["direct_url"]["dir_info"]["editable"] = True
    elif case == "version":
        data["installed"][1]["metadata"]["version"] = "2.1"
    inspect.write_text(json.dumps(data))

    result, summary = publish_and_replay([CLOSURE, *args], report, capsys, code)
    assert result["schema"] == "lure-installed-profile-v3"
    assert result["status"] == summary["status"] == status
    assert result["alert_counts"]["affected"] == (0 if case == "core" else 1)
    assert result["counts"]["source_review"] == int(case == "editable")
    assert result["counts"]["version_mismatch"] == int(case == "version")
    assert result["project_metadata"]["checks"]["requires_dist"] is (case != "root")
    assert summary["project_metadata"] == result["project_metadata"]
    assert summary["closure"] == {
        "status": "match",
        "counts": {"reachable": reachable, "active_requirements": active, "issues": 0},
    }
    assert result["closure"] == {**summary["closure"], "issues": []}


def test_missing_installed_root_does_not_fall_back_to_project(installed_cli, capsys):
    args, report, _, inspect = installed_cli
    data = json.loads(inspect.read_bytes())
    data["installed"].pop(0)
    inspect.write_text(json.dumps(data))
    result, summary = publish_and_replay([*args, CLOSURE], report, capsys, 1)
    assert result["status"] == "drift"
    assert result["project_metadata"]["status"] == "missing"
    assert summary["closure"] == {
        "status": "drift", "counts": {"reachable": 0, "active_requirements": 0, "issues": 2},
    }
    assert result["closure"] == {
        **summary["closure"], "issues": [
            {"package": "base-lib", "kind": "unreachable"},
            {"package": "example", "kind": "missing_root"},
        ],
    }


@pytest.mark.parametrize("field,value", [
    ("requires_dist", PRIVATE),
    ("requires_dist", [f"{PRIVATE} (!)"]),
    ("requires_dist", [f'{PRIVATE} @ {URL} ; extra == "preview"']),
    ("requires_dist", [f"{PRIVATE}===1"]),
    ("requires_dist", [f'{PRIVATE}; "dev" in dependency_groups']),
    ("requires_python", f">={PRIVATE}"),
    ("provides_extra", [f"{PRIVATE}!"]),
])
def test_invalid_transitive_metadata_is_private_and_opt_in(installed_cli, capsys, field, value):
    args, report, _, inspect = installed_cli
    v3 = report.with_name("v3.json")
    publish_and_replay([*args, CLOSURE], v3, capsys, 0)
    data = json.loads(inspect.read_bytes())
    data["installed"][1]["metadata"][field] = value
    inspect.write_text(json.dumps(data))
    # V2 only checks root declarations, including when replaying older evidence.
    result, _ = publish_and_replay(args, report.with_name("v2.json"), capsys, 0)
    assert result["schema"] == "lure-installed-profile-v2"
    assert_rejected([*args, CLOSURE, "--out", str(report)], report.parent, capsys)
    assert_rejected([*args, CLOSURE, "--verify", str(v3)], report.parent, capsys)


@pytest.mark.parametrize("mode", ["--out", "--verify"])
def test_invalid_closure_options_rejected_before_export(cli, installed_cli, capsys, mode):
    plain, report, export = cli
    args, _, _, _ = installed_cli
    if mode == "--verify":
        report.write_bytes(b"retained report")
    for options in (plain, [CLOSURE, *args], [LEGACY, *args]):
        assert_rejected([*options, CLOSURE, mode, str(report)], report.parent, capsys)
    export.assert_not_called()


def test_replay_requires_the_exact_schema_mode(installed_cli, capsys):
    args, report, _, inspect = installed_cli
    v2 = report.with_name("v2.json")
    previous, _ = publish_and_replay(args, v2, capsys, 0)
    publish_and_replay([*args, CLOSURE], report, capsys, 0)
    installed = profile._sibling("installed_dependency_profile")
    legacy = installed.compare_installation(
        PROJECT, previous["profile"], inspect.read_bytes(), legacy=True,
    )
    v1 = report.with_name("v1.json")
    v1.write_bytes(profile.alerts._encode(legacy))
    assert profile.main([*args, LEGACY, "--verify", str(v1)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["legacy_inspect_v1"] is True
    assert "closure" not in legacy and "closure" not in summary

    for path in (v1, v2):
        assert_rejected([*args, CLOSURE, "--verify", str(path)], report.parent, capsys)
    for options in (args, [LEGACY, *args]):
        assert_rejected([*options, "--verify", str(report)], report.parent, capsys)


@pytest.mark.parametrize("change", ["inspect", "report", "issues"])
def test_replay_rejects_modified_evidence_without_repair(installed_cli, capsys, change):
    args, report, _, inspect = installed_cli
    args.append(CLOSURE)
    data = json.loads(inspect.read_bytes())
    data["installed"][1]["metadata"]["requires_dist"] = [PRIVATE]
    inspect.write_text(json.dumps(data))
    result, _ = publish_and_replay(args, report, capsys, 1)
    if change == "issues":
        # Even with identical status, counts and input digests, issues are bound.
        result["closure"]["issues"][0]["package"] = "example"
        report.write_bytes(profile.alerts._encode(result))
    else:
        path = inspect if change == "inspect" else report
        path.write_bytes(path.read_bytes() + b"\n")
    assert_rejected([*args, "--verify", str(report)], report.parent, capsys)


def test_closure_never_overwrites_existing_report_or_inspect(installed_cli, capsys):
    args, report, _, inspect = installed_cli
    report.write_bytes(b"retained report")
    for path in (report, inspect):
        assert_rejected([*args, CLOSURE, "--out", str(path)], report.parent, capsys)
