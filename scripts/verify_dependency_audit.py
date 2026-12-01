"""Replay retained dependency-audit evidence offline, without refreshing advisories.

Use trusted reviewer scripts and packaging==26.3. The bundle supplies data only.
This checks consistency, not issuer authenticity, execution, freshness or safety.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
import tomllib
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

MAX_RECORD_BYTES = 64 * 1024
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
COMMON_FILES = {"requirements.txt", "inventory.json", "pip-audit.json", "coverage.json"}
COMMON_FIELDS = {
    "format",
    "started_at",
    "finished_at",
    "status",
    "auditor",
    "coverage_parser",
    "python",
    "platform",
    "machine",
    "inventory_kind",
    "scope",
    "hashes",
    "expected_packages",
    "checked_packages",
    "vulnerabilities",
    "skipped_packages",
    "inventory_exit_code",
    "audit_exit_code",
    "coverage_exit_code",
}
SCOPES = {
    "runtime": {
        "all runtime-lock extras and groups; markers evaluated on this interpreter/platform",
    },
    "build": {
        "declared hash-pinned build tools; not runtime or installed environment coverage",
        "declared hash-pinned build tools only; not runtime or installed environment coverage",
    },
}
LIMITATIONS = [
    "unsigned local consistency evidence; not issuer authentication or proof of execution",
    "recorded marker environment is replayed, not measured or attested",
    "retained advisory responses are not refreshed; no current security-clearance claim",
    "runtime export completeness and build dependency closure are not independently resolved",
    "no artifact download/hash authentication, reachability analysis, or compliance verdict",
    "trusted reviewer code and filesystem ancestors required; not an atomic snapshot",
    "logs and unrelated entries are unverified; replay does not approve them for sharing",
]


def _load(name):
    # Only reviewer-controlled sibling scripts, never a path from the audit bundle.
    spec = importlib.util.spec_from_file_location(
        "lure_review_" + name, Path(__file__).resolve().with_name(name + ".py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _capture(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("verification input must be a bounded regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("verification input is empty or exceeds byte limit")
    return raw


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _timestamp(value):
    if not isinstance(value, str) or len(value) > 64 or "T" not in value:
        raise ValueError("invalid audit timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("audit timestamps must have an offset")
    return parsed


def verify(bundle: Path, *, source: Path | None = None):
    if version("packaging") != "26.3":
        raise ValueError("review requires packaging==26.3")
    bundle = Path(bundle).absolute()
    if bundle.is_symlink() or not bundle.is_dir():
        raise ValueError("audit bundle must be a real directory")
    coverage = _load("check_audit_coverage")
    audit = _load("audit_dependencies")
    record_raw = _capture(bundle / "audit-record.json", MAX_RECORD_BYTES)
    record = coverage.strict_json(record_raw)
    if not isinstance(record, dict):
        raise ValueError("audit record must be an object")
    kind = record.get("inventory_kind")
    if not isinstance(kind, str) or kind not in SCOPES:
        raise ValueError("unsupported audit inventory")
    sources = (
        {"pyproject.toml", "uv.lock"}
        if kind == "runtime"
        else {"pyproject.toml", "build-requirements.in", "build-requirements.txt"}
    )
    fields = COMMON_FIELDS | ({"export_exit_code"} if kind == "runtime" else set())
    if (
        set(record) != fields
        or record["format"] != "lure-dependency-audit-v1"
        or record["auditor"] != audit.AUDITOR
        or record["coverage_parser"] != audit.COVERAGE_PARSER
        or not isinstance(record["scope"], str)
        or record["scope"] not in SCOPES[kind]
        or not isinstance(record["hashes"], dict)
        or set(record["hashes"]) != sources | COMMON_FILES
    ):
        raise ValueError("unsupported or incomplete audit record")
    if _timestamp(record["finished_at"]) < _timestamp(record["started_at"]):
        raise ValueError("audit timestamps are reversed")
    inputs = {}
    for filename in sorted(sources | COMMON_FILES):
        maximum = MAX_INPUT_BYTES if filename in sources else MAX_REPORT_BYTES
        if kind == "build" and filename in sources:
            maximum = 1024 * 1024
        raw = _capture(bundle / filename, maximum)
        digest = record["hashes"][filename]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("invalid audit digest")
        if _digest(raw) != digest:
            raise ValueError("retained audit bytes changed")
        inputs[filename] = raw
    source_match = None
    if source is not None:
        source = Path(source)
        if source.is_symlink() or not source.is_dir():
            raise ValueError("source checkout must be a real directory")
        for filename in sources:
            if _capture(source / filename, MAX_INPUT_BYTES) != inputs[filename]:
                raise ValueError("source inputs differ from retained snapshots")
        source_match = True
    if kind == "runtime":
        audit._public_lock(inputs["pyproject.toml"], inputs["uv.lock"])
    else:
        audit._build_profile(inputs)
        if inputs["requirements.txt"] != inputs["build-requirements.txt"]:
            raise ValueError("audited requirements differ from declared build inventory")
    selected = coverage.strict_json(inputs["inventory.json"])
    if not isinstance(selected, dict):
        raise ValueError("inventory must be an object")
    environment = coverage.marker_environment(selected.get("environment"))
    for field, marker in (
        ("python", "python_full_version"),
        ("platform", "platform_system"),
        ("machine", "platform_machine"),
    ):
        if record[field] != environment[marker]:
            raise ValueError("record and marker environment disagree")
    expected_inventory = coverage.inventory(inputs["requirements.txt"], environment=environment)
    if _canonical(selected) != _canonical(expected_inventory):
        raise ValueError("selected inventory does not reconstruct from requirements")
    if kind == "runtime":
        locked = {
            coverage._package(item["name"], item["version"])
            for item in tomllib.loads(inputs["uv.lock"].decode("utf-8"))["package"]
            if item["source"] == {"registry": "https://pypi.org/simple"}
        }
        if any(
            coverage._package(item["name"], item["version"]) not in locked
            for item in selected["selected_packages"]
        ):
            raise ValueError("selected runtime package is absent from retained lock")
    # Parse every JSON source strictly before deriving or comparing any claims.
    coverage.strict_json(inputs["pip-audit.json"])
    compared = coverage.strict_json(inputs["coverage.json"])
    expected_coverage = coverage.reconcile(
        inputs["inventory.json"],
        inputs["pip-audit.json"],
        environment=environment,
    )
    if expected_coverage["status"] != "complete" or _canonical(compared) != _canonical(
        expected_coverage
    ):
        raise ValueError("complete coverage does not reconstruct")
    checked, vulnerabilities, skipped = audit._counts(inputs["pip-audit.json"])
    result = 1 if vulnerabilities else 0
    expected = {
        "status": "known_vulnerabilities" if result else "no_known_vulnerabilities",
        "expected_packages": selected["selected_count"],
        "checked_packages": checked,
        "vulnerabilities": vulnerabilities,
        "skipped_packages": 0,
        "inventory_exit_code": 0,
        "coverage_exit_code": 0,
        "audit_exit_code": result,
    }
    if kind == "runtime":
        expected["export_exit_code"] = 0
    if (
        skipped
        or checked != selected["selected_count"]
        or any(_canonical(record[key]) != _canonical(value) for key, value in expected.items())
    ):
        raise ValueError("audit status or counts do not reconstruct")
    # Detect ordinary modification during review, not concurrent adversarial replacement.
    if _capture(bundle / "audit-record.json", MAX_RECORD_BYTES) != record_raw:
        raise ValueError("audit record changed during verification")
    for filename, raw in inputs.items():
        if _capture(bundle / filename, MAX_REPORT_BYTES) != raw:
            raise ValueError("audit input changed during verification")
    if source is not None:
        for filename in sources:
            if _capture(source / filename, MAX_INPUT_BYTES) != inputs[filename]:
                raise ValueError("source input changed during verification")
    return {
        "format": "lure-dependency-audit-verification-v1",
        "matches_replay": True,
        "authenticated": False,
        "advisories_refreshed": False,
        "source_inputs_match": source_match,
        "inventory_kind": kind,
        "audit_record_sha256": _digest(record_raw),
        "recorded_status": expected["status"],
        "checked_packages": checked,
        "vulnerabilities": vulnerabilities,
        "limitations": list(LIMITATIONS),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--source", type=Path, help="optionally require exact source-input matches")
    args = parser.parse_args(argv)
    try:
        result = verify(args.bundle, source=args.source)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        ImportError,
    ) as exc:
        print(
            json.dumps(
                {
                    "format": "lure-dependency-audit-verification-v1",
                    "matches_replay": False,
                    "error_type": type(exc).__name__,
                },
                sort_keys=True,
            )
        )
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 1 if result["vulnerabilities"] else 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
