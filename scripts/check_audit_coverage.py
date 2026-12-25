"""Exact selected-inventory reconciliation using pinned PyPA packaging, no project imports.

Invoked in the isolated audit-tool environment. No advisory/network calls occur.
Requirements are a bounded uv public-registry export, not a general pip input.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from importlib.metadata import version
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, canonicalize_version
from packaging.version import Version

PARSER_VERSION = "26.3"
MAX_BYTES = 16 * 1024 * 1024
MAX_PACKAGES = 10000
_HASHES = re.compile(r"(?:\s+--hash=sha256:[0-9a-f]{64})*")


def capture(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("coverage input is missing, nonregular or oversized")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("coverage input exceeds its byte limit")
    return raw


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate coverage field")
            result[key] = value
        return result

    def invalid(value):
        raise ValueError("nonfinite coverage value")

    def finite(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("nonfinite coverage value")
        return result

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=invalid, parse_float=finite
    )


def _package(name, version_text):
    if not isinstance(name, str) or not isinstance(version_text, str):
        raise ValueError("package identity must be text")
    name = canonicalize_name(name, validate=True)
    Version(version_text)  # canonicalize_version alone may preserve invalid input.
    return name, canonicalize_version(version_text)


def marker_environment(value):
    """Validate a complete recorded marker context; never fill omissions locally."""
    keys = {
        "implementation_name",
        "implementation_version",
        "os_name",
        "platform_machine",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_full_version",
        "platform_python_implementation",
        "python_version",
        "sys_platform",
    }
    if (
        not isinstance(value, dict)
        or set(value) != keys
        or any(
            not isinstance(item, str)
            or len(item) > 1024
            or any(ord(character) < 32 or 127 <= ord(character) < 160 for character in item)
            for item in value.values()
        )
    ):
        raise ValueError("marker environment must be complete bounded text")
    full = Version(value["python_full_version"])
    Version(value["implementation_version"])
    if len(full.release) < 2 or value["python_version"] != ".".join(
        str(part) for part in full.release[:2]
    ):
        raise ValueError("marker Python versions disagree")
    return dict(value)


def inventory(raw, *, environment=None, allow_empty_profile=False):
    environment = marker_environment(default_environment() if environment is None else environment)
    logical, pending = [], ""
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        continued = line.endswith("\\")
        pending += (" " if pending else "") + (line[:-1].rstrip() if continued else line)
        if not continued:
            logical.append(pending)
            pending = ""
            if len(logical) > MAX_PACKAGES:
                raise ValueError("requirement inventory exceeds package limit")
    if pending:
        raise ValueError("unfinished requirement continuation")
    selected, excluded = {}, 0
    for line in logical:
        head = re.split(r"\s+--hash=", line, maxsplit=1)[0]
        if len(head) > 8192 or not _HASHES.fullmatch(line[len(head) :]):
            raise ValueError("unsupported requirement options or excessive marker")
        requirement = Requirement(head)
        specifiers = list(requirement.specifier)
        if (
            requirement.url is not None
            or requirement.extras
            or len(specifiers) != 1
            or specifiers[0].operator != "=="
            or "*" in specifiers[0].version
        ):
            raise ValueError("require an exact public package pin without extras or URLs")
        name, package_version = _package(requirement.name, specifiers[0].version)
        if requirement.marker is not None and not requirement.marker.evaluate(
            environment=environment, context="requirement"
        ):
            excluded += 1
            continue
        if name in selected:
            raise ValueError("duplicate active package pin")
        selected[name] = package_version
    # Only the distinct profile reviewer can establish that all declared
    # requirements are inactive. The advisory audit still requires real pins.
    if not selected and not allow_empty_profile:
        raise ValueError("no packages selected for this environment")
    return {
        "format": "lure-audit-inventory-v1",
        "parser": f"packaging=={PARSER_VERSION}",
        "requirements_sha256": digest(raw),
        "environment": environment,
        "selected_packages": [
            {"name": name, "version": selected[name]} for name in sorted(selected)
        ],
        "selected_count": len(selected),
        "excluded_marker_lines": excluded,
    }


def reconcile(inventory_raw, report_raw, *, environment=None):
    environment = marker_environment(default_environment() if environment is None else environment)
    retained, report = strict_json(inventory_raw), strict_json(report_raw)
    if (
        not isinstance(retained, dict)
        or retained.get("format") != "lure-audit-inventory-v1"
        or retained.get("parser") != f"packaging=={PARSER_VERSION}"
        or retained.get("environment") != environment
    ):
        raise ValueError("inventory is not for this parser and environment")
    expected = {}
    rows = retained.get("selected_packages")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_PACKAGES:
        raise ValueError("invalid selected inventory")
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"name", "version"}:
            raise ValueError("invalid selected package")
        name, package_version = _package(row["name"], row["version"])
        if name in expected:
            raise ValueError("duplicate selected package")
        expected[name] = package_version
    if type(retained.get("selected_count")) is not int or retained["selected_count"] != len(
        expected
    ):
        raise ValueError("selected count does not match inventory")
    rows = report.get("dependencies") if isinstance(report, dict) else None
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_PACKAGES:
        raise ValueError("audit has no bounded dependency inventory")
    actual, skipped = {}, []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid reported package")
        if "skip_reason" in row:
            skipped.append(canonicalize_name(row["name"], validate=True))
            continue
        name, package_version = _package(row.get("name"), row.get("version"))
        if name in actual:
            raise ValueError("duplicate reported normalized package")
        actual[name] = package_version
    missing, unexpected = (
        sorted(expected.keys() - actual.keys()),
        sorted(actual.keys() - expected.keys()),
    )
    changed = sorted(
        name for name in expected.keys() & actual.keys() if expected[name] != actual[name]
    )
    complete = not (missing or unexpected or changed or skipped)
    return {
        "format": "lure-audit-coverage-v1",
        "status": "complete" if complete else "incomplete",
        "inventory_sha256": digest(inventory_raw),
        "report_sha256": digest(report_raw),
        "selected_count": len(expected),
        "checked_count": len(actual),
        "missing_packages": missing,
        "unexpected_packages": unexpected,
        "version_mismatches": changed,
        "skipped_packages": sorted(skipped),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--requirements", type=Path)
    operation.add_argument("--inventory", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if version("packaging") != PARSER_VERSION:
        parser.exit(2, "coverage parser version mismatch\n")
    try:
        if args.requirements:
            if args.report is not None:
                raise ValueError("inventory preparation does not accept a report")
            result = inventory(capture(args.requirements))
        else:
            if args.report is None:
                raise ValueError("reconciliation requires a report")
            result = reconcile(capture(args.inventory), capture(args.report))
        raw = (json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        if len(raw) > MAX_BYTES:
            raise ValueError("coverage output exceeds byte limit")
        with args.out.open("xb") as output:
            output.write(raw)
        return 1 if result.get("status") == "incomplete" else 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        parser.exit(2, f"coverage check incomplete ({type(exc).__name__})\n")


if __name__ == "__main__":
    raise SystemExit(main())
