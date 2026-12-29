"""Check installed inventory, root declarations and optionally dependency closure.

The pip inspect input is evidence, never code: do not open its paths or URLs.
Only call this helper with a profile freshly computed by check_dependency_profile.
"""

from __future__ import annotations

import importlib.util
import tomllib
from importlib.metadata import version as distribution_version
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, canonicalize_version
from packaging.version import Version


def _sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


alerts = _sibling("reconcile_dependabot")

MAX_DISTRIBUTIONS = 10_000
PACKAGE_STATES = ("match", "missing", "unexpected", "version_mismatch")
ALERT_STATES = ("affected", "outside_reported_range", "not_installed", "not_evaluated")


def _identity(metadata):
    name = canonicalize_name(alerts._text(metadata["name"]), validate=True)
    version = Version(alerts._text(metadata["version"], 100))
    if version.is_prerelease or version.is_devrelease or version.local:
        raise ValueError("nonfinal or local version requires separate review")
    return name, canonicalize_version(version)


def _observed(raw, environment, root):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= alerts.MAX_BYTES:
        raise ValueError("inspection input byte limit exceeded")
    report = alerts._json(raw)
    if report["version"] != "1" or report["environment"] != environment:
        raise ValueError("unsupported inspection format or marker environment mismatch")
    pip_version = alerts._text(report["pip_version"], 100)
    Version(pip_version)
    items = report["installed"]
    if not isinstance(items, list) or len(items) > MAX_DISTRIBUTIONS:
        raise ValueError("expected a bounded installed distribution list")
    observed = {}
    root_metadata = None
    for item in items:
        name, value = _identity(item["metadata"])
        if name in observed:
            raise ValueError("duplicate normalized distribution name")
        alerts._text(item["metadata_location"], 8192)
        editable = False
        if "direct_url" in item:
            direct = item["direct_url"]
            if not isinstance(direct, dict):
                raise ValueError("invalid direct reference")
            alerts._text(direct["url"], 8192)
            info = direct.get("dir_info", {})
            if not isinstance(info, dict) or type(info.get("editable", False)) is not bool:
                raise ValueError("invalid editable declaration")
            editable = info.get("editable", False)
        observed[name] = value, editable, "direct_url" in item
        if name == root:
            root_metadata = item["metadata"]
    return pip_version, observed, root_metadata, items


def _installed_alerts(comparison, observed):
    # Scope and range validity were checked by the universal comparator. Use
    # the reported range again: unexpected versions need not be in the lock.
    rows = []
    for row in comparison["alerts"]:
        name = row["package"]
        version = observed[name][0] if row["ecosystem"] == "pip" and name in observed else None
        if row["status"] == "not_evaluated":
            status = "not_evaluated"
        elif version is None:
            status = "not_installed"
        elif SpecifierSet(row["reported_range"]).contains(version, prereleases=True):
            status = "affected"
        else:
            status = "outside_reported_range"
        rows.append({"alert_number": row["alert_number"], "package": name,
                     "installed_version": version, "status": status})
    return rows


def compare_installation(project_raw, profile, inspect_raw, *, legacy=False, check_closure=False):
    """Compare the local project plus every selected dependency, without ignore lists."""
    comparison = profile["lock_comparison"]
    if comparison["sources"]["project_sha256"] != alerts._hash(project_raw):
        raise ValueError("profile project mismatch")
    if type(legacy) is not bool:
        raise ValueError("legacy must be boolean")
    if type(check_closure) is not bool or (legacy and check_closure):
        raise ValueError("closure requires a boolean option and non-legacy comparison")
    if check_closure and distribution_version("packaging") != alerts.PARSER:
        raise ValueError("closure requires packaging==26.3")
    project = tomllib.loads(project_raw.decode("utf-8"))["project"]
    root, version = _identity(project)
    selected = profile["inventory"]
    environment = selected["environment"]
    try:
        pip_version, observed, metadata, installed = _observed(inspect_raw, environment, root)
        if not legacy:
            project_metadata = _sibling("project_metadata").compare(project, metadata)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        # Parser errors can include private names and requirement text.
        raise ValueError("invalid inspection or project metadata") from None
    expected = {item["name"]: item["version"] for item in selected["selected_packages"]}
    expected[root] = version
    packages = []
    source_review = 0
    for name in sorted(expected.keys() | observed.keys()):
        wanted = expected.get(name)
        actual, editable, direct = observed.get(name, (None, False, False))
        status = ("unexpected" if wanted is None else "missing" if actual is None else
                  "version_mismatch" if wanted != actual else "match")
        source_review += int(editable or (direct and name != root))
        packages.append({
            "name": name, "expected_version": wanted, "installed_version": actual,
            "status": status, "editable": editable, "direct_url": direct,
        })
    counts = {state: sum(p["status"] == state for p in packages) for state in PACKAGE_STATES}
    counts["source_review"] = source_review
    rows = _installed_alerts(comparison, observed)
    findings = {state: sum(r["status"] == state for r in rows) for state in ALERT_STATES}
    status = ("incomplete" if profile["status"] == "incomplete" or findings["not_evaluated"]
              else "drift" if counts["match"] != len(packages) or source_review
              else "affected" if findings["affected"] else "matches_profile")
    result = {
        "schema": "lure-installed-profile-v1", "status": status, "profile": profile,
        "inspect_sha256": alerts._hash(inspect_raw), "pip_version": pip_version,
        "packages": packages, "counts": counts, "alerts": rows,
        "alert_counts": {"supplied_alerts": len(rows), **findings},
        "limitations": [
            "supplied_metadata_only_not_proof_of_inventory_completeness_or_origin",
            "name_version_agreement_not_artifact_identity_or_integrity",
            "editable_and_nonproject_direct_references_require_source_review",
            "marker_agreement_not_evidence_of_target_interpreter_or_runtime_reachability",
            "no_advisory_refresh_dependency_installation_or_deployment_approval",
        ],
    }
    if legacy:
        return result

    result["schema"] = "lure-installed-profile-v2"
    result["project_metadata"] = project_metadata
    drift = project_metadata["status"] != "match"
    if check_closure:
        result["schema"] = "lure-installed-profile-v3"
        result["closure"] = _sibling("dependency_closure").check_closure(
            root, profile["extras"], environment, installed,
        )
        result["limitations"].append(
            "closure_checks_supplied_metadata_only_not_installed_bytes_or_runtime_reachability"
        )
        drift = drift or result["closure"]["status"] == "drift"
    else:
        result["limitations"].append(
            "root_dependency_declarations_only_not_build_or_transitive_metadata"
        )
    if drift and status != "incomplete":
        result["status"] = "drift"
    return result
