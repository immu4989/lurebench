"""Compare retained GitHub pip alerts with a reviewed uv lock, offline and read-only.

Use reviewer-controlled scripts and packaging==26.3. No alert is dismissed and
no completeness, freshness, issuer authenticity or installed exposure is inferred.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import re
import sys
from importlib.metadata import version
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

PARSER = "26.3"
MAX_BYTES = 16 * 1024 * 1024
MAX_ALERTS = 10_000
MAX_COMPARISONS = 1_000_000
STATES = ("affected", "outside_reported_range", "package_absent", "not_evaluated")
LIMITATIONS = [
    "supplied_alerts_only_not_proof_of_complete_pagination_or_current_github_state",
    "retained_sources_not_authenticated_advisories_or_trusted_timestamps",
    "universal_lock_versions_not_installed_environment_or_runtime_reachability",
    "project_and_lock_identity_checked_not_dependency_resolution_freshness",
    "outside_reported_range_not_all_vulnerabilities_fixed_or_github_alert_closed",
    "package_absence_not_safety_of_other_manifests_or_user_selected_extras",
    "prerelease_dev_local_versions_and_arbitrary_equality_require_separate_review",
    "no_alert_dismissal_merge_release_or_deployment_authorization",
    "quiescent_trusted_local_inputs_not_atomic_capture_or_adversarial_filesystem_safety",
]


def _helper():
    spec = importlib.util.spec_from_file_location(
        "reviewed_lock_parser", Path(__file__).with_name("export_lock_sbom.py"),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _text(value, limit=200):
    if not isinstance(value, str) or not 1 <= len(value) <= limit or any(
        ord(c) < 32 or 127 <= ord(c) < 160 or 0xD800 <= ord(c) <= 0xDFFF for c in value
    ):
        raise ValueError("alert comparison requires bounded text without controls")
    return value


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate alert field")
            result[key] = value
        return result

    def invalid(value):
        raise ValueError("nonfinite alert value")

    result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid)
    pending, count = [(result, 0)], 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if depth > 32 or count > 200_000:
            raise ValueError("alert JSON structure limit exceeded")
        if isinstance(item, str) and any(0xD800 <= ord(c) <= 0xDFFF for c in item):
            raise ValueError("invalid Unicode in alert JSON")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("nonfinite alert value")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for pair in item.items() for child in pair)
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return result


def _encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
            + "\n").encode()


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def reconcile(project_raw, lock_raw, alerts_raw, repository):
    if version("packaging") != PARSER:
        raise ValueError("alert comparison requires packaging==26.3")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}",
                        _text(repository)):
        raise ValueError("invalid GitHub repository identity")
    if any(not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_BYTES
           for raw in (project_raw, lock_raw, alerts_raw)):
        raise ValueError("alert comparison input byte limit exceeded")
    root, nodes, _ = _helper()._lock(project_raw, lock_raw)
    packages = {}
    for name, value in nodes:
        if (name, value) != root:
            packages.setdefault(name, []).append(str(Version(value)))
    for values in packages.values():
        values.sort(key=lambda value: (Version(value), value))
    alerts = _json(alerts_raw)
    if not isinstance(alerts, list) or len(alerts) > MAX_ALERTS:
        raise ValueError("expected a bounded flat array of retained alerts")
    rows, seen, comparisons = [], set(), 0
    for alert in alerts:
        number = alert["number"]
        if type(number) is not int or not 1 <= number <= 2**53 - 1 or number in seen:
            raise ValueError("invalid or duplicate retained alert number")
        seen.add(number)
        if alert["state"] != "open":
            raise ValueError("comparison requires an open-alert snapshot")
        if alert["html_url"] != f"https://github.com/{repository}/security/dependabot/{number}":
            raise ValueError("retained alert repository binding differs")
        dependency, advisory, vulnerability = (
            alert["dependency"], alert["security_advisory"], alert["security_vulnerability"],
        )
        package = dependency["package"]
        ecosystem, name = _text(package["ecosystem"]), _text(package["name"])
        counterpart = vulnerability["package"]
        if (counterpart["ecosystem"] != ecosystem or
                (canonicalize_name(counterpart["name"], validate=True) !=
                 canonicalize_name(name, validate=True) if ecosystem == "pip"
                 else counterpart["name"] != name)):
            raise ValueError("retained alert package identities disagree")
        manifest = _text(dependency["manifest_path"], 1024)
        ghsa = _text(advisory["ghsa_id"])
        if not re.fullmatch(
            r"GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}", ghsa,
        ):
            raise ValueError("invalid advisory identity")
        severity = advisory["severity"]
        if severity not in ("low", "medium", "high", "critical"):
            raise ValueError("invalid advisory severity")
        affected_range = _text(vulnerability["vulnerable_version_range"], 1000)
        patched = vulnerability["first_patched_version"]
        fixed = None if patched is None else _text(patched["identifier"], 100)
        name = canonicalize_name(name, validate=True) if ecosystem == "pip" else name
        row = {
            "alert_number": number, "ghsa_id": ghsa, "severity": severity,
            "ecosystem": ecosystem, "manifest": manifest, "package": name,
            "reported_range": affected_range, "reported_first_patched_version": fixed,
            "locked_versions": [], "affected_versions": [],
            "status": "not_evaluated", "reason": None,
        }
        if ecosystem != "pip":
            row["reason"] = "unsupported_ecosystem"
        elif manifest != "uv.lock":
            row["reason"] = "different_manifest"
        elif advisory["withdrawn_at"] is not None:
            row["reason"] = "withdrawn_advisory_requires_review"
        elif name == root[0]:
            row["reason"] = "local_project_not_public_registry_pin"
        else:
            if fixed is not None:
                Version(fixed)
            try:
                selected = SpecifierSet(affected_range)
            except InvalidSpecifier:
                row["reason"] = "unsupported_version_range"
            else:
                values = packages.get(name, [])
                row["locked_versions"] = list(values)
                comparisons += len(values)
                if comparisons > MAX_COMPARISONS:
                    raise ValueError("alert comparison work limit exceeded")
                if not tuple(selected) or any(part.operator == "===" for part in selected):
                    row["reason"] = "unsupported_version_range"
                elif any(Version(value).is_prerelease or Version(value).is_devrelease
                         or Version(value).local for value in values) or any(
                    Version(part.version.removesuffix(".*")).is_prerelease
                    or Version(part.version.removesuffix(".*")).is_devrelease
                    or Version(part.version.removesuffix(".*")).local for part in selected
                ):
                    row["reason"] = "nonfinal_or_local_version_requires_review"
                elif selected.is_unsatisfiable():
                    row["reason"] = "empty_version_range_requires_review"
                else:
                    row["affected_versions"] = [
                        value for value in values
                        if selected.contains(Version(value), prereleases=True)
                    ]
                    row["status"] = ("package_absent" if not values else "affected"
                                     if row["affected_versions"] else "outside_reported_range")
        rows.append(row)
    counts = {state: sum(row["status"] == state for row in rows) for state in STATES}
    status = ("incomplete" if not rows or counts["not_evaluated"] else
              "affected" if counts["affected"] else "no_reported_range_matches")
    return {
        "schema": "lure-dependabot-lock-comparison-v1", "repository": repository,
        "manifest": "uv.lock", "parser": f"packaging=={PARSER}", "status": status,
        "counts": {"supplied_alerts": len(rows), **counts},
        "sources": {"project_sha256": _hash(project_raw), "lock_sha256": _hash(lock_raw),
                    "alerts_sha256": _hash(alerts_raw)},
        "alerts": sorted(rows, key=lambda row: row["alert_number"]),
        "limitations": list(LIMITATIONS),
    }


def compare_files(root, alerts, repository, *, output=None, verify=None):
    if (output is None) == (verify is None):
        raise ValueError("select exactly one report creation or verification path")
    helper = _helper()
    paths = (Path(root) / "pyproject.toml", Path(root) / "uv.lock", Path(alerts))
    raw = tuple(helper._capture(path, MAX_BYTES) for path in paths)
    supplied = None if verify is None else helper._capture(Path(verify), MAX_BYTES)
    report = reconcile(*raw, repository)
    encoded = _encode(report)
    if len(encoded) > MAX_BYTES:
        raise ValueError("alert comparison output byte limit exceeded")
    if tuple(helper._capture(path, MAX_BYTES) for path in paths) != raw:
        raise ValueError("alert comparison inputs changed during analysis")
    if verify is not None:
        if helper._capture(Path(verify), MAX_BYTES) != supplied or supplied != encoded:
            raise ValueError("alert comparison does not match retained sources")
    else:
        helper._write_new(Path(output), encoded)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--alerts", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args(argv)
    try:
        report = compare_files(args.root, args.alerts, args.repository,
                               output=args.out, verify=args.verify)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, AttributeError):
        print("Dependency-alert comparison failed; review inputs and pinned tools.",
              file=sys.stderr)
        return 2
    print(json.dumps({"status": report["status"], "counts": report["counts"]}, sort_keys=True))
    return {"no_reported_range_matches": 0, "affected": 1, "incomplete": 2}[report["status"]]


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
