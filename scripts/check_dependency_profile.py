"""Compare retained alerts with a locked core or extras selection for this interpreter.

Only use trusted, static, single-project metadata, reviewed scripts and an approved
absolute uv executable. Never accept a caller-provided export at the CLI.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, canonicalize_version
from packaging.version import Version


def _sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


alerts = _sibling("reconcile_dependabot")
coverage = _sibling("check_audit_coverage")
lock = alerts._helper()
LIMIT = alerts.MAX_BYTES
STATES = ("affected", "outside_reported_range", "not_selected", "not_evaluated")
EXITS = {"no_reported_profile_matches": 0, "matches_profile": 0,
         "affected": 1, "drift": 1, "incomplete": 2}


def _selection(project_raw, extras):
    data = tomllib.loads(project_raw.decode("utf-8"))
    project = data["project"]
    if project.get("dynamic") or set(data.get("tool", {}).get("uv", {})) - {
        "constraint-dependencies",
    }:
        raise ValueError("only static single-project metadata with optional uv constraints")
    optional = project.get("optional-dependencies", {})
    if (not isinstance(optional, dict) or not isinstance(extras, (list, tuple))
            or len(extras) > 64 or any(
                not isinstance(name, str) or len(name) > 100 or name not in optional
                or canonicalize_name(name, validate=True) != name for name in extras
            ) or len(set(extras)) != len(extras)):
        raise ValueError("expected distinct canonical extras declared by this project")
    groups = [project.get("dependencies", []), *(optional[name] for name in extras)]
    if any(not isinstance(group, list) for group in groups):
        raise ValueError("unexpected dependency metadata")
    requirements = [Requirement(item) for group in groups for item in group]
    if any(req.url is not None for req in requirements):
        raise ValueError("direct references not supported")
    return sorted(extras), requirements


def _inventory(raw, requirements, extras):
    if not isinstance(raw, bytes) or len(raw) > LIMIT:
        raise ValueError("export byte limit exceeded")
    environment = coverage.marker_environment(default_environment())
    active = [
        req for req in requirements if not req.marker or any(
            req.marker.evaluate(environment={**environment, "extra": name})
            for name in ("", *extras)
        )
    ]
    inventory = coverage.inventory(raw, environment=environment, allow_empty_profile=not active)
    selected = {p["name"]: p["version"] for p in inventory["selected_packages"]}
    for req in active:
        value = selected.get(canonicalize_name(req.name))
        if value is None or not req.specifier.contains(value, prereleases=True):
            raise ValueError("active direct requirement not accounted for")
    if not active and selected:
        raise ValueError("unexpected packages for a dependency-free profile")
    return inventory


def profile_report(project_raw, lock_raw, alerts_raw, repository, *, extras, requirements_raw):
    """Classify an approved uv export; this helper does not establish export provenance."""
    return _report(project_raw, lock_raw, alerts_raw, repository, extras,
                   lambda _: requirements_raw)


def _report(project_raw, lock_raw, alerts_raw, repository, extras, export):
    # Validate the snapshot, public lock and requested extras before running a tool.
    comparison = alerts.reconcile(project_raw, lock_raw, alerts_raw, repository)
    extras, requirements = _selection(project_raw, extras)
    inventory = _inventory(export(extras), requirements, extras)
    root, nodes, _ = lock._lock(project_raw, lock_raw)
    pins = {(name, canonicalize_version(Version(value))) for name, value in nodes
            if name != root[0]}
    selected = {item["name"]: item["version"] for item in inventory["selected_packages"]}
    if not selected.items() <= pins:
        raise ValueError("selected package not pinned by the public lock")

    rows = []
    for source in comparison["alerts"]:
        value = selected.get(source["package"]) if source["ecosystem"] == "pip" else None
        if source["status"] == "not_evaluated":
            state = "not_evaluated"
        elif value is None:
            state = "not_selected"
        elif any(canonicalize_version(v) == value for v in source["affected_versions"]):
            state = "affected"
        else:
            state = "outside_reported_range"
        rows.append({
            "alert_number": source["alert_number"], "package": source["package"],
            "selected_version": value, "status": state,
        })
    counts = {state: sum(row["status"] == state for row in rows) for state in STATES}
    status = ("incomplete" if not rows or counts["not_evaluated"] else
              "affected" if counts["affected"] else "no_reported_profile_matches")
    return {
        "schema": "lure-dependency-profile-v1", "repository": repository,
        "status": status, "extras": extras, "exporter": f"uv {lock.UV_VERSION}",
        "inventory": inventory, "lock_comparison": comparison,
        "alerts": rows, "counts": {"supplied_alerts": len(rows), **counts},
        "limitations": [
            "retained_alerts_only_not_a_complete_or_authenticated_audit",
            "approved_uv_export_for_this_host_and_interpreter_no_dependency_groups",
            "not_selected_is_not_remediation_or_proof_of_absence_from_an_installation",
            "no_runtime_reachability_installation_or_deployment_approval",
            "trust_reviewed_local_metadata_tools_and_quiescent_storage",
        ],
    }


def _export(project_raw, lock_raw, extras, uv):
    """Isolate the pinned offline export from checkout files, configuration and UV_*."""
    exe = Path(uv)
    if not exe.is_absolute() or not exe.is_file():
        raise ValueError("expected an approved absolute uv path")
    with tempfile.TemporaryDirectory(prefix="dependency-profile-") as directory:
        stage = Path(directory)
        lock._write_new(stage / "pyproject.toml", project_raw)
        lock._write_new(stage / "uv.lock", lock_raw)
        env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR")
               if key in os.environ}
        env.update({"TMPDIR": directory, "TMP": directory, "TEMP": directory})
        options = dict(cwd=directory, env=env, stdin=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
        result = subprocess.run([exe, "--version"], stdout=subprocess.PIPE, timeout=10, **options)
        if not re.fullmatch(
            rb"uv " + re.escape(lock.UV_VERSION.encode()) + rb"(?: \([^\r\n]{1,200}\))?\r?\n?",
            result.stdout,
        ):
            raise ValueError("unexpected uv version")
        command = [
            exe, "export", "--offline", "--locked", "--no-default-groups",
            "--no-header", "--no-annotate", "--no-hashes", "--no-emit-project",
            "--no-python-downloads", "--no-config", "--no-cache",
            "--format", "requirements-txt", "--python", sys.executable,
        ]
        for extra in extras:
            command.extend(["--extra", extra])
        with tempfile.TemporaryFile(dir=directory) as output:
            subprocess.run(command, stdout=output, timeout=60, **options)
            output.seek(0)
            raw = output.read(LIMIT + 1)
        if (lock._capture(stage / "pyproject.toml", LIMIT) != project_raw
                or lock._capture(stage / "uv.lock", LIMIT) != lock_raw or len(raw) > LIMIT):
            raise ValueError("changed metadata or oversized export")
        return raw


def _compare(args):
    if args.root.is_symlink():
        raise ValueError("expected nonsymlink project root")
    paths = (args.root / "pyproject.toml", args.root / "uv.lock", args.alerts)
    if args.inspect is not None:
        paths += (args.inspect,)
    raw = tuple(lock._capture(path, LIMIT) for path in paths)
    supplied = None if args.verify is None else lock._capture(args.verify, LIMIT)
    result = _report(*raw[:3], args.repository, args.extra,
                     lambda extras: _export(*raw[:2], extras, args.uv))
    if args.inspect is not None:
        installed = _sibling("installed_dependency_profile")
        result = installed.compare_installation(
            raw[0], result, raw[3], legacy=bool(args.legacy_inspect_v1),
            check_closure=bool(args.check_closure),
        )
    encoded = alerts._encode(result)
    if len(encoded) > LIMIT or tuple(lock._capture(path, LIMIT) for path in paths) != raw:
        raise ValueError("profile report too large or inputs changed")
    if args.verify is None:
        lock._write_new(args.out, encoded)
    elif lock._capture(args.verify, LIMIT) != supplied or supplied != encoded:
        raise ValueError("profile verification failed")
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid arguments")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            raise ValueError("duplicate argument")
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, action=_Once)
    parser.add_argument("--alerts", type=Path, required=True, action=_Once)
    parser.add_argument("--repository", required=True, action=_Once)
    parser.add_argument("--uv", type=Path, required=True, action=_Once)
    parser.add_argument("--extra", action="append", default=[])
    parser.add_argument("--inspect", type=Path, action=_Once,
                        help="also compare retained pip inspect v1 metadata with this profile")
    parser.add_argument("--check-closure", action="count", default=0,
                        help="with --inspect, check the full declared dependency chain (v3)")
    parser.add_argument("--legacy-inspect-v1", action="count", default=0,
                        help="only replay a pre-v2 installed report without declaration checks")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, action=_Once)
    mode.add_argument("--verify", type=Path, action=_Once)
    try:
        args = parser.parse_args(argv)
        if args.check_closure and (
            args.check_closure != 1 or args.inspect is None or args.legacy_inspect_v1
        ):
            raise ValueError("closure requires installed v3 comparison")
        if args.legacy_inspect_v1 and (
            args.legacy_inspect_v1 != 1 or args.inspect is None or args.verify is None
        ):
            raise ValueError("legacy mode requires installed v1 verification")
        args.root = args.root or Path(".")
        result = _compare(args)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, AttributeError,
            subprocess.SubprocessError, OverflowError):
        print("Profile comparison failed; check inputs, environment and pinned tools.",
              file=sys.stderr)
        return 2
    profile = result.get("profile", result)
    summary = {
        "status": result["status"], "counts": result["counts"],
        "lock_status": profile["lock_comparison"]["status"],
        "lock_affected": profile["lock_comparison"]["counts"]["affected"],
        "selected_packages": profile["inventory"]["selected_count"],
    }
    if args.inspect is not None:
        summary["alert_counts"] = result["alert_counts"]
        summary["profile_status"] = profile["status"]
        if args.legacy_inspect_v1:
            summary["legacy_inspect_v1"] = True
        else:
            summary["project_metadata"] = result["project_metadata"]
        if args.check_closure:
            summary["closure"] = {key: result["closure"][key] for key in ("status", "counts")}
    print(json.dumps(summary, sort_keys=True))
    return EXITS[result["status"]]


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
