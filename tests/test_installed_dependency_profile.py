"""Offline comparison of synthetic pip inspect snapshots with exported dependency profiles."""

import hashlib
import importlib.util
import json
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_dependency_profile.py"
SPEC = importlib.util.spec_from_file_location("check_dependency_profile", SCRIPT)
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)

REPOSITORY = "example/demo-app"
PROJECT = b"""\
[project]
name = "demo-app"
version = "1.0.0"
dependencies = ["base-lib>=2"]

[project.optional-dependencies]
plots = ["chart-lib"]
"""
LOCK = b"""\
[[package]]
name = "demo-app"
version = "1.0.0"
source = { editable = "." }
dependencies = [{ name = "base-lib" }]

[package.optional-dependencies]
plots = [{ name = "chart-lib" }]

[[package]]
name = "base-lib"
version = "2.1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "chart-lib"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
"""
PRIVATE = "private-inspect-marker"
URL = f"file:///{PRIVATE}/checkout"
PLOT_REQUIREMENT = 'chart-lib; extra == "plots"'
MATCHING_METADATA = {
    "status": "match",
    "checks": {"requires_python": True, "provides_extra": True, "requires_dist": True},
}
MISSING_METADATA = {
    "status": "missing",
    "checks": {"requires_python": False, "provides_extra": False, "requires_dist": False},
}


def alert(number, name, affected):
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


def make_profile(*alerts, plots=False):
    pins = b"Base_Lib==2.1.0\n"
    return profile.profile_report(
        PROJECT, LOCK, json.dumps(alerts).encode(), REPOSITORY,
        extras=["plots"] if plots else [],
        requirements_raw=pins + (b"chart-lib==3.0.0\n" if plots else b""),
    )


@pytest.fixture
def expected():
    return make_profile(alert(1, "Base.Lib", "<2"), alert(2, "chart-lib", "<4"))


def distribution(name, version):
    return {
        "metadata": {
            "metadata_version": "2.4", "name": name, "version": version,
            "description": f"{PRIVATE} description",
        },
        "metadata_location": f"/{PRIVATE}/site-packages/{name}-{version}.dist-info",
        "installer": "pip",
        "requested": True,
    }


def snapshot(expected):
    project = distribution("Demo_App", "1.0")
    project["metadata"].update(
        provides_extra=["plots"], requires_dist=[PLOT_REQUIREMENT, "Base_Lib >= 2"],
    )
    return {
        "version": "1",
        "pip_version": "25.2",
        "environment": expected["inventory"]["environment"].copy(),
        "installed": [project, distribution("BASE.lib", "2.1.0.0")],
    }


def compare(expected, data, *, project=PROJECT, **options):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    installed = profile._sibling("installed_dependency_profile")
    return installed.compare_installation(project, expected, raw, **options)


def package(name, expected, installed, status, *, editable=False, direct_url=False):
    return {
        "name": name, "expected_version": expected, "installed_version": installed,
        "status": status, "editable": editable, "direct_url": direct_url,
    }


def finding(number, name, installed, status):
    return {
        "alert_number": number, "package": name, "installed_version": installed, "status": status,
    }


@pytest.mark.parametrize("legacy", [False, True], ids=["v2", "legacy-v1"])
def test_private_canonical_report_binds_exact_inspect_bytes(expected, capsys, monkeypatch, legacy):
    def forbidden(*args, **kwargs):
        pytest.fail("retained inspection must not start a subprocess")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    data = snapshot(expected)
    if legacy:
        # Replay the original v1 snapshot, which had no dependency metadata.
        data["installed"][0] = distribution("Demo_App", "1.0")
    data["installed"][0]["direct_url"] = {
        "url": f"file:///{PRIVATE}/demo.whl", "archive_info": {},
    }
    data["installed"][1]["metadata"]["author_email"] = f"{PRIVATE}@example.org"
    raw = json.dumps(data, indent=2).encode()
    original = deepcopy(expected)
    report = compare(expected, raw, legacy=legacy)
    fields = {
        "schema", "status", "profile", "inspect_sha256", "pip_version", "packages", "counts",
        "alerts", "alert_counts", "limitations",
    }
    if legacy:
        assert report.keys() == fields
        assert report["schema"] == "lure-installed-profile-v1"
        assert report["limitations"] == [
            "supplied_metadata_only_not_proof_of_inventory_completeness_or_origin",
            "name_version_agreement_not_artifact_identity_or_integrity",
            "editable_and_nonproject_direct_references_require_source_review",
            "marker_agreement_not_evidence_of_target_interpreter_or_runtime_reachability",
            "no_advisory_refresh_dependency_installation_or_deployment_approval",
        ]
    else:
        assert report.keys() == fields | {"project_metadata"}
        assert report["schema"] == "lure-installed-profile-v2"
        assert report["project_metadata"] == MATCHING_METADATA
    assert report["status"] == "matches_profile"
    assert report["profile"] == original
    assert report["inspect_sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["pip_version"] == "25.2"
    assert report["packages"] == [
        package("base-lib", "2.1", "2.1", "match"),
        package("demo-app", "1", "1", "match", direct_url=True),
    ]
    assert report["counts"] == {
        "match": 2, "missing": 0, "unexpected": 0, "version_mismatch": 0, "source_review": 0,
    }
    assert report["alerts"] == [
        finding(1, "base-lib", "2.1", "outside_reported_range"),
        finding(2, "chart-lib", None, "not_installed"),
    ]
    assert report["alert_counts"] == {
        "supplied_alerts": 2, "affected": 0, "outside_reported_range": 1,
        "not_installed": 1, "not_evaluated": 0,
    }
    for topic in ("artifact", "reachability", "deployment"):
        assert any(topic in note for note in report["limitations"])
    assert PRIVATE not in json.dumps(report)
    assert compare(expected, raw, legacy=legacy) == report
    assert compare(expected, raw + b"\n", legacy=legacy) == {
        **report, "inspect_sha256": hashlib.sha256(raw + b"\n").hexdigest(),
    }
    assert capsys.readouterr() == ("", "")


def test_recheck_observed_versions_even_for_unselected_and_absent_lock_packages():
    expected = make_profile(
        alert(4, "base-lib", ">=2, <3"), alert(3, "Other.Lib", "==5.*"),
        alert(2, "Chart_Lib", "<3"), alert(1, "Base.Lib", ">=1.5, <2"),
    )
    assert [r["status"] for r in expected["lock_comparison"]["alerts"]] == [
        "outside_reported_range", "outside_reported_range", "package_absent", "affected",
    ]
    data = snapshot(expected)
    data["installed"] = [
        distribution("other_lib", "5.2.0"), distribution("Chart.Lib", "2.0"),
        data["installed"][0], distribution("base-lib", "1.5.0"),
    ]
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["project_metadata"] == MATCHING_METADATA
    assert report["packages"] == [
        package("base-lib", "2.1", "1.5", "version_mismatch"),
        package("chart-lib", None, "2", "unexpected"),
        package("demo-app", "1", "1", "match"),
        package("other-lib", None, "5.2", "unexpected"),
    ]
    assert report["counts"] == {
        "match": 1, "missing": 0, "unexpected": 2, "version_mismatch": 1, "source_review": 0,
    }
    assert report["alerts"] == [
        finding(1, "base-lib", "1.5", "affected"),
        finding(2, "chart-lib", "2", "affected"),
        finding(3, "other-lib", "5.2", "affected"),
        finding(4, "base-lib", "1.5", "outside_reported_range"),
    ]
    assert report["alert_counts"] == {
        "supplied_alerts": 4, "affected": 3, "outside_reported_range": 1,
        "not_installed": 0, "not_evaluated": 0,
    }


def test_selected_extra_can_match_an_alert_without_drift():
    expected = make_profile(alert(1, "chart-lib", "<4"), plots=True)
    data = snapshot(expected)
    data["installed"].append(distribution("Chart_Lib", "3.0"))
    report = compare(expected, data)
    assert report["status"] == "affected"
    assert report["project_metadata"] == MATCHING_METADATA
    assert report["counts"]["match"] == 3
    assert report["alerts"] == [finding(1, "chart-lib", "3", "affected")]


@pytest.mark.parametrize("index,name,version", [(0, "demo-app", "1"), (1, "base-lib", "2.1")])
def test_project_and_selected_dependency_are_both_required(expected, index, name, version):
    data = snapshot(expected)
    data["installed"].pop(index)
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["counts"]["missing"] == 1
    assert package(name, version, None, "missing") in report["packages"]
    assert report["project_metadata"] == (MISSING_METADATA if index == 0 else MATCHING_METADATA)
    if name == "base-lib":
        assert report["alerts"][0] == finding(1, name, None, "not_installed")


def test_empty_installation_reports_all_expected_packages_missing(expected):
    data = snapshot(expected)
    data["installed"] = []
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["counts"]["missing"] == 2
    assert report["project_metadata"] == MISSING_METADATA
    assert report["alert_counts"]["not_installed"] == 2


@pytest.mark.parametrize("field,value", [
    ("requires_python", ">=3.11"),
    ("provides_extra", None),
    ("requires_dist", None),
    ("requires_dist", ["base-lib>=2.1", PLOT_REQUIREMENT]),
    ("requires_dist", ["base-lib>=2"]),
    ("requires_dist", ["base-lib>=2", "chart-lib"]),
    ("requires_dist", ["base-lib>=2", PLOT_REQUIREMENT, PLOT_REQUIREMENT]),
    ("requires_dist", ["base-lib>=2", PLOT_REQUIREMENT, f"{PRIVATE}>=1"]),
])
def test_same_version_stale_project_metadata_is_private_drift(expected, field, value):
    data = snapshot(expected)
    metadata = data["installed"][0]["metadata"]
    if value is None:
        del metadata[field]
    else:
        metadata[field] = value
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["counts"]["match"] == 2
    assert report["project_metadata"] == {
        "status": "drift", "checks": {**MATCHING_METADATA["checks"], field: False},
    }
    assert all(isinstance(value, bool) for value in report["project_metadata"]["checks"].values())
    assert PRIVATE not in json.dumps(report)


@pytest.mark.parametrize("affected,status", [("<3", "drift"), ("<2 || >4", "incomplete")])
def test_metadata_drift_outranks_affected_but_not_incomplete(affected, status):
    expected = make_profile(alert(1, "base-lib", affected))
    data = snapshot(expected)
    data["installed"][0]["metadata"]["provides_extra"] = ["retired"]
    report = compare(expected, data)
    assert report["project_metadata"]["status"] == "drift"
    assert report["status"] == status


@pytest.mark.parametrize("requires_python,match", [("<4, >=3.11", True), (">=3.11", False)])
def test_python_specifiers_with_no_dependency_or_extra_arrays(requires_python, match):
    project = b'[project]\nname = "demo-app"\nversion = "1"\nrequires-python = ">=3.11,<4"\n'
    lock = b'[[package]]\nname = "demo-app"\nversion = "1"\nsource = { editable = "." }\n'
    expected = profile.profile_report(
        project, lock, json.dumps([alert(1, "base-lib", "<2")]).encode(), REPOSITORY,
        extras=[], requirements_raw=b"",
    )
    data = snapshot(expected)
    root = distribution("demo-app", "1")
    root["metadata"]["requires_python"] = requires_python
    data["installed"] = [root]
    report = compare(expected, data, project=project)
    assert report["status"] == ("matches_profile" if match else "drift")
    assert report["project_metadata"] == {
        "status": "match" if match else "drift",
        "checks": {"requires_python": match, "provides_extra": True, "requires_dist": True},
    }


def test_root_version_mismatch_alone_is_drift(expected):
    data = snapshot(expected)
    data["installed"][0]["metadata"]["version"] = "1.0.0.post1"
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert package("demo-app", "1", "1.post1", "version_mismatch") in report["packages"]


def test_even_installed_tooling_is_unexpected_when_not_selected(expected):
    data = snapshot(expected)
    data["installed"].append(distribution("pip", "25.2"))
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert package("pip", None, "25.2", "unexpected") in report["packages"]


@pytest.mark.parametrize("index,name,editable", [
    (0, "demo-app", True), (1, "base-lib", False), (1, "base-lib", True),
])
def test_source_review_alone_is_drift_counted_once_per_package(expected, index, name, editable):
    data = snapshot(expected)
    data["installed"][index]["direct_url"] = {
        "url": URL, "dir_info": {"editable": editable},
    }
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["counts"]["match"] == 2
    assert report["counts"]["source_review"] == 1
    row = next(row for row in report["packages"] if row["name"] == name)
    assert row["editable"] is editable
    assert row["direct_url"] is True
    assert PRIVATE not in json.dumps(report)


def test_each_source_needing_review_counts_even_when_versions_match_an_alert():
    expected = make_profile(alert(1, "base-lib", "<3"))
    data = snapshot(expected)
    data["installed"][0]["direct_url"] = {"url": URL, "dir_info": {"editable": True}}
    data["installed"][1]["direct_url"] = {"url": f"file:///{PRIVATE}/base.whl", "archive_info": {}}
    report = compare(expected, data)
    assert report["status"] == "drift"
    assert report["counts"]["source_review"] == 2
    assert report["alert_counts"]["affected"] == 1
    assert PRIVATE not in json.dumps(report)


def test_incomplete_outranks_drift_and_an_installed_match():
    other_manifest = alert(3, "chart-lib", "<4")
    other_manifest["dependency"]["manifest_path"] = "requirements.txt"
    expected = make_profile(
        alert(1, "base-lib", "<3"), alert(2, "base-lib", "<2 || >4"), other_manifest,
    )
    data = snapshot(expected)
    data["installed"].pop(0)
    report = compare(expected, data)
    assert report["status"] == "incomplete"
    assert report["counts"]["missing"] == 1
    assert report["project_metadata"] == MISSING_METADATA
    assert report["alerts"] == [
        finding(1, "base-lib", "2.1", "affected"),
        finding(2, "base-lib", "2.1", "not_evaluated"),
        finding(3, "chart-lib", None, "not_evaluated"),
    ]
    assert report["alert_counts"]["not_evaluated"] == 2


def test_empty_alert_snapshot_stays_incomplete_even_with_exact_installation():
    expected = make_profile()
    report = compare(expected, snapshot(expected))
    assert report["status"] == "incomplete"
    assert report["alerts"] == []
    assert report["alert_counts"]["supplied_alerts"] == 0


@pytest.mark.parametrize("field,value", [
    ("version", 1), ("version", "2"), ("version", "1.0"),
    ("pip_version", 25), ("pip_version", ""), ("pip_version", "not-a-version"),
    ("environment", None), ("installed", {}), ("installed", [None]),
])
def test_invalid_inspect_format(expected, field, value):
    data = snapshot(expected)
    data[field] = value
    with pytest.raises((ValueError, TypeError)):
        compare(expected, data)


@pytest.mark.parametrize("field", ["version", "pip_version", "environment", "installed"])
def test_required_inspect_fields(expected, field):
    data = snapshot(expected)
    del data[field]
    with pytest.raises((ValueError, KeyError)):
        compare(expected, data)


@pytest.mark.parametrize("mutation", [
    lambda env: env.pop("platform_release"),
    lambda env: env.update(extra="plots"),
    lambda env: env.update(platform_machine=env["platform_machine"] + "-other"),
    lambda env: env.update(python_full_version="3.8.1", python_version="3.8"),
])
def test_complete_matching_marker_environment_required(expected, mutation):
    data = snapshot(expected)
    mutation(data["environment"])
    with pytest.raises(ValueError):
        compare(expected, data)


@pytest.mark.parametrize("mutation", [
    lambda row: row.pop("metadata"),
    lambda row: row["metadata"].pop("name"),
    lambda row: row["metadata"].pop("version"),
    lambda row: row["metadata"].update(name="not a name"),
    lambda row: row["metadata"].update(name=42),
    lambda row: row["metadata"].update(version=2),
    lambda row: row.pop("metadata_location"),
    lambda row: row.update(metadata_location=""),
    lambda row: row.update(metadata_location=False),
])
def test_malformed_distribution_rejected(expected, mutation):
    data = snapshot(expected)
    mutation(data["installed"][1])
    with pytest.raises((ValueError, KeyError)):
        compare(expected, data)


@pytest.mark.parametrize("version", ["2.1", "2.2"])
def test_duplicate_normalized_names_rejected_even_when_versions_agree(expected, version):
    data = snapshot(expected)
    data["installed"].append(distribution("base_lib", version))
    with pytest.raises(ValueError):
        compare(expected, data)


@pytest.mark.parametrize("version", ["bad", "2rc1", "2.dev1", "2+local"])
def test_unsupported_versions_rejected_even_on_unexpected_packages(expected, version):
    data = snapshot(expected)
    data["installed"].append(distribution("other", version))
    with pytest.raises(ValueError):
        compare(expected, data)


@pytest.mark.parametrize("direct", [
    None, URL, {}, {"url": ""}, {"url": 1}, {"url": URL, "dir_info": []},
    {"url": URL, "dir_info": {"editable": 1}},
    {"url": URL, "dir_info": {"editable": "false"}},
])
def test_malformed_sources_rejected_without_disclosure(expected, direct, capsys):
    data = snapshot(expected)
    data["installed"][0]["direct_url"] = direct
    with pytest.raises((ValueError, KeyError)) as exc:
        compare(expected, data)
    assert PRIVATE not in str(exc.value)
    assert capsys.readouterr() == ("", "")


def test_invalid_or_ambiguous_json_rejected(expected):
    raw = json.dumps(snapshot(expected)).encode()
    for invalid in (b"{", b"\xff", b'{"version": "1", ' + raw[1:]):
        with pytest.raises(ValueError):
            compare(expected, invalid)
