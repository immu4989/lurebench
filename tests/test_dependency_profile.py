"""Offline profile comparisons over synthetic, already-exported uv pins."""

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


profile_report = load_script("check_dependency_profile").profile_report
reconcile = load_script("reconcile_dependabot").reconcile
inventory = load_script("check_audit_coverage").inventory

REPOSITORY = "example/project"
PROJECT = b"""\
[project]
name = "example"
version = "1.0"
dependencies = ["sample-lib"]

[project.optional-dependencies]
plots = ["chart-lib"]
docs = ["renderer"]

[dependency-groups]
dev = ["linter"]
"""
EMPTY_CORE = PROJECT.replace(b'dependencies = ["sample-lib"]', b"dependencies = []")
CORE_PINS = b"""\
sample-lib==1.5 ; python_version < '3.11'
Sample_Lib==2.1 ; python_version >= '3.11'
"""


def lock(*packages):
    text = '[[package]]\nname="example"\nversion="1.0"\nsource={editable="."}\n'
    for name, version in packages:
        text += (
            f'[[package]]\nname="{name}"\nversion="{version}"\n'
            'source={registry="https://pypi.org/simple"}\n'
        )
    return text.encode()


OPTIONAL = (("chart-lib", "3.0.0"), ("renderer", "4.2"), ("linter", "1.2"))
LOCK = lock(("sample-lib", "1.5"), ("sample-lib", "2.1"), *OPTIONAL)


def alert(number=1, name="Sample.Lib", affected="<2", fixed="2.0"):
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
            "package": package,
            "vulnerable_version_range": affected,
            "first_patched_version": None if fixed is None else {"identifier": fixed},
        },
    }


def compare(alerts, *, pins=CORE_PINS, extras=(), project=PROJECT, locked=LOCK):
    raw = json.dumps(alerts).encode()
    report = profile_report(
        project, locked, raw, REPOSITORY, extras=list(extras), requirements_raw=pins,
    )
    assert report["schema"] == "lure-dependency-profile-v1"
    assert report["repository"] == REPOSITORY
    assert report["extras"] == sorted(extras)
    assert report["limitations"]
    assert report["lock_comparison"] == reconcile(project, locked, raw, REPOSITORY)
    rows = report["alerts"]
    assert sorted(row["alert_number"] for row in rows) == sorted(a["number"] for a in alerts)
    assert report["counts"]["supplied_alerts"] == len(alerts)
    for status in ("affected", "outside_reported_range", "not_selected", "not_evaluated"):
        assert report["counts"][status] == sum(row["status"] == status for row in rows)
    return report


def test_core_uses_active_pin_and_preserves_all_lock_findings():
    report = compare([alert(), alert(2, "Chart_Lib", "<4", "4.0")])
    assert report["status"] == "no_reported_profile_matches"
    assert report["inventory"].keys() == inventory(CORE_PINS).keys()
    assert report["inventory"]["selected_count"] == 1
    assert report["inventory"]["excluded_marker_lines"] == 1
    assert report["inventory"]["selected_packages"] == [{"name": "sample-lib", "version": "2.1"}]
    rows = {row["alert_number"]: row for row in report["alerts"]}
    assert rows[1]["package"] == "sample-lib"
    assert rows[1]["selected_version"] == "2.1"
    assert rows[1]["status"] == "outside_reported_range"
    assert rows[2]["package"] == "chart-lib"
    assert rows[2]["selected_version"] is None
    assert rows[2]["status"] == "not_selected"
    assert report["lock_comparison"]["counts"]["affected"] == 2


def test_sorted_extras_canonical_inventory_and_repeatable_result():
    pins = CORE_PINS + b"chart-lib==3.0.0\nrenderer==4.2\n"
    alerts = [alert(1, "chart-lib", "<4", "4.0"), alert(2, "linter")]
    report = compare(alerts, pins=pins, extras=["plots", "docs"])
    assert report == compare(alerts, pins=pins, extras=["docs", "plots"])
    assert report["inventory"]["selected_packages"] == [
        {"name": "chart-lib", "version": "3"},
        {"name": "renderer", "version": "4.2"},
        {"name": "sample-lib", "version": "2.1"},
    ]
    assert report["status"] == "affected"
    assert {r["package"]: r["status"] for r in report["alerts"]} == {
        "chart-lib": "affected", "linter": "not_selected",
    }


@pytest.mark.parametrize("affected, row_status, status", [
    (">=2, <3", "affected", "affected"),
    ("<2", "outside_reported_range", "no_reported_profile_matches"),
])
def test_range_membership_without_reported_patch(affected, row_status, status):
    report = compare([alert(affected=affected, fixed=None)])
    assert report["status"] == status
    assert report["alerts"][0]["status"] == row_status
    assert report["alerts"][0]["selected_version"] == "2.1"
    assert report["lock_comparison"]["alerts"][0]["reported_first_patched_version"] is None


@pytest.mark.parametrize("pin", [b"unknown==1.5", b"sample-lib==9.9", b"example==1.0"])
def test_unknown_version_mismatch_or_project_pin_rejected(pin):
    with pytest.raises(ValueError):
        compare([alert()], pins=pin + b"\n")


@pytest.mark.parametrize("extras", [["missing"], ["dev"], ["plots", "plots"]])
def test_unknown_group_or_duplicate_extra_rejected(extras):
    with pytest.raises(ValueError):
        compare([alert()], extras=extras)


@pytest.mark.parametrize("name", ["sample-lib", "chart-lib"])
def test_incomplete_takes_precedence_even_with_an_affected_pin(name):
    report = compare([alert(1, affected="<3", fixed=None), alert(2, name, "<2 || >4", None)])
    assert report["status"] == "incomplete"
    assert {r["alert_number"]: r["status"] for r in report["alerts"]} == {
        1: "affected", 2: "not_evaluated",
    }


def test_empty_snapshot_is_incomplete():
    report = compare([])
    assert report["status"] == "incomplete"
    assert report["alerts"] == []


def test_empty_core_keeps_optional_lock_finding():
    report = compare(
        [alert(1, "chart-lib", "<4", None)], pins=b"", project=EMPTY_CORE, locked=lock(*OPTIONAL),
    )
    assert report["status"] == "no_reported_profile_matches"
    assert report["inventory"].keys() == inventory(CORE_PINS).keys()
    assert report["inventory"]["selected_count"] == 0
    assert report["inventory"]["selected_packages"] == []
    assert report["alerts"][0]["status"] == "not_selected"
    assert report["alerts"][0]["selected_version"] is None
    assert report["lock_comparison"]["status"] == "affected"


def test_marker_inactive_dependencies_can_leave_profile_empty_but_not_an_audit():
    project = PROJECT.replace(b'"sample-lib"', b'"sample-lib; python_version < \'3.10\'"')
    pins = b"sample-lib==1.5 ; python_version < '3.10'\n"
    result = compare([alert()], pins=pins, project=project)
    assert result["inventory"]["selected_packages"] == []
    assert result["inventory"]["excluded_marker_lines"] == 1
    assert result["alerts"][0]["status"] == "not_selected"
    assert result["lock_comparison"]["counts"]["affected"] == 1
    with pytest.raises(ValueError):
        inventory(pins)


@pytest.mark.parametrize("pins", [b"", b"sample-lib==1.5 ; python_version < '3.10'\n"])
def test_empty_export_for_active_dependencies_is_not_a_clear_profile(pins):
    with pytest.raises(ValueError):
        compare([alert()], pins=pins)


def test_valid_project_pin_and_other_pin_cannot_mask_dropped_direct_dependency():
    with pytest.raises(ValueError):
        compare([alert()], pins=CORE_PINS + b"example==1.0\n")
    with pytest.raises(ValueError):
        compare([alert()], pins=b"chart-lib==3.0.0\n", extras=["plots"])
