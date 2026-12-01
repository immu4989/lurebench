"""Audit public locked dependencies using uv and PyPA pip-audit, not project imports.

Run from a trusted checkout with Python 3.11+ and uv on PATH. This contacts public
package/advisory services and installs the isolated audit tool, not project extras.
The output is local diagnostic evidence, not a signed security attestation.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import platform
import subprocess
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

AUDITOR = "pip-audit==2.10.1"
COVERAGE_PARSER = "packaging==26.3"
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
STAGE_TIMEOUT_SECONDS = 240


def _capture(path: Path, limit: int) -> bytes:
    # Inputs are maintainer-controlled checkout/tool files, not hostile uploads.
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("audit input is missing, nonregular or oversized")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("audit input exceeds the byte limit")
    return raw


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _public_lock(project_raw: bytes, lock_raw: bytes) -> None:
    project = tomllib.loads(project_raw.decode("utf-8"))["project"]["name"]
    packages = tomllib.loads(lock_raw.decode("utf-8"))["package"]
    if not isinstance(packages, list) or not packages:
        raise ValueError("lockfile has no package inventory")
    local = 0
    for package in packages:
        source = package["source"]
        if source == {"editable": "."} and package["name"] == project:
            local += 1
        elif source != {"registry": "https://pypi.org/simple"}:
            raise ValueError("only the root project and public PyPI packages are supported")
    if local != 1:
        raise ValueError("lockfile must contain exactly one local root project")


def _counts(raw: bytes) -> tuple[int, int, int]:
    report = json.loads(raw)
    dependencies = report["dependencies"]
    if not isinstance(dependencies, list) or not dependencies:
        raise ValueError("audit report has no checked inventory")
    seen, vulnerabilities, skipped = set(), 0, 0
    for item in dependencies:
        name, version = item["name"], item.get("version")
        if not isinstance(name, str) or not name:
            raise ValueError("audit report has an invalid package")
        if "skip_reason" in item:
            skipped += 1
            continue
        if not isinstance(version, str) or not version or (name, version) in seen:
            raise ValueError("audit report has an invalid or duplicate package")
        seen.add((name, version))
        vulns = item["vulns"]
        if not isinstance(vulns, list):
            raise ValueError("audit report has an invalid vulnerability list")
        for vulnerability in vulns:
            if not isinstance(vulnerability.get("id"), str) or not vulnerability["id"]:
                raise ValueError("audit report has an invalid vulnerability identifier")
        vulnerabilities += len(vulns)
    return len(seen), vulnerabilities, skipped


def _build_profile(inputs: dict[str, bytes]) -> dict[str, str]:
    # Reuse the build driver's pure preflight; never load the project/backend.
    spec = importlib.util.spec_from_file_location(
        "lure_build_profile", Path(__file__).resolve().with_name("build_locked.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.profile(inputs)[2]


def audit(root: Path, output: Path, *, uv: str = "uv", scope: str = "runtime") -> int:
    if scope not in {"runtime", "build"}:
        raise ValueError("unknown dependency inventory")
    # Exclusive creation avoids overwriting a previous report or confusing two runs.
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    root, output = root.absolute(), output.absolute()
    record = {
        "format": "lure-dependency-audit-v1",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "status": "incomplete",
        "auditor": AUDITOR,
        "coverage_parser": COVERAGE_PARSER,
        "python": platform.python_version(),
        "platform": platform.system(),
        "machine": platform.machine(),
        "inventory_kind": scope,
        "scope": (
            "all runtime-lock extras and groups; markers evaluated on this interpreter/platform"
            if scope == "runtime"
            else "declared hash-pinned build tools; not runtime or installed environment coverage"
        ),
        "hashes": {},
    }
    result = 2
    stage = "inputs"
    try:
        project_raw = _capture(root / "pyproject.toml", MAX_INPUT_BYTES)
        sources = {"pyproject.toml": project_raw}
        if scope == "runtime":
            sources["uv.lock"] = _capture(root / "uv.lock", MAX_INPUT_BYTES)
            _public_lock(project_raw, sources["uv.lock"])
        else:
            if len(project_raw) > 1024 * 1024:
                raise ValueError("build metadata exceeds profile")
            for filename in ("build-requirements.in", "build-requirements.txt"):
                sources[filename] = _capture(root / filename, 1024 * 1024)
            expected_build = _build_profile(sources)
        for filename, raw in sources.items():
            record["hashes"][filename] = _digest(raw)
            (output / filename).write_bytes(raw)
        requirements = output / "requirements.txt"
        if scope == "build":
            requirements.write_bytes(sources["build-requirements.txt"])
            record["hashes"]["requirements.txt"] = _digest(sources["build-requirements.txt"])
        report = output / "pip-audit.json"
        inventory = output / "inventory.json"
        coverage = output / "coverage.json"
        checker = Path(__file__).resolve().with_name("check_audit_coverage.py")
        isolated = [
            uv,
            "tool",
            "run",
            "--python",
            sys.executable,
            "--from",
            AUDITOR,
            "--with",
            COVERAGE_PARSER,
        ]
        commands = [
            (
                "export",
                [
                    uv,
                    "export",
                    "--locked",
                    "--offline",
                    "--all-extras",
                    "--all-groups",
                    "--no-emit-project",
                    "--no-header",
                    "--format",
                    "requirements-txt",
                    "--output-file",
                    str(requirements),
                ],
            ),
            (
                "inventory",
                [
                    *isolated,
                    "python",
                    "-I",
                    str(checker),
                    "--requirements",
                    str(requirements),
                    "--out",
                    str(inventory),
                ],
            ),
            (
                "audit",
                [
                    *isolated,
                    "pip-audit",
                    "--requirement",
                    str(requirements),
                    "--no-deps",
                    "--disable-pip",
                    "--strict",
                    "--format",
                    "json",
                    "--progress-spinner",
                    "off",
                    "--output",
                    str(report),
                ],
            ),
            (
                "coverage",
                [
                    *isolated,
                    "python",
                    "-I",
                    str(checker),
                    "--inventory",
                    str(inventory),
                    "--report",
                    str(report),
                    "--out",
                    str(coverage),
                ],
            ),
        ]
        for stage, command in commands if scope == "runtime" else commands[1:]:
            with (output / f"{stage}.log").open("xb") as log:
                process = subprocess.run(
                    command,
                    cwd=root,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=STAGE_TIMEOUT_SECONDS,
                    check=False,
                )
            record[f"{stage}_exit_code"] = process.returncode
            if stage == "export":
                if process.returncode:
                    raise ValueError("locked export failed")
                record["hashes"]["requirements.txt"] = _digest(
                    _capture(requirements, MAX_REPORT_BYTES)
                )
            elif stage == "inventory":
                if process.returncode:
                    raise ValueError("selected inventory preparation failed")
                inventory_raw = _capture(inventory, MAX_REPORT_BYTES)
                record["hashes"]["inventory.json"] = _digest(inventory_raw)
                selected = json.loads(inventory_raw)
                count = selected.get("selected_count")
                if (
                    selected.get("format") != "lure-audit-inventory-v1"
                    or selected.get("requirements_sha256") != record["hashes"]["requirements.txt"]
                    or type(count) is not int
                    or count < 1
                ):
                    raise ValueError("selected inventory does not bind the export")
                record["expected_packages"] = count
                if scope == "build" and count != len(expected_build):
                    raise ValueError("selected inventory differs from declared build tools")
            elif stage == "coverage":
                coverage_raw = _capture(coverage, MAX_REPORT_BYTES)
                record["hashes"]["coverage.json"] = _digest(coverage_raw)
                compared = json.loads(coverage_raw)
                if (
                    process.returncode
                    or compared.get("format") != "lure-audit-coverage-v1"
                    or compared.get("status") != "complete"
                    or compared.get("inventory_sha256") != record["hashes"]["inventory.json"]
                    or type(compared.get("selected_count")) is not int
                    or type(compared.get("checked_count")) is not int
                    or compared.get("selected_count") != record["expected_packages"]
                    or compared.get("checked_count") != record["expected_packages"]
                    or any(
                        compared.get(key) != []
                        for key in (
                            "missing_packages",
                            "unexpected_packages",
                            "version_mismatches",
                            "skipped_packages",
                        )
                    )
                ):
                    raise ValueError("audit did not cover the exact selected package inventory")
            elif stage == "audit":
                observed = _capture(report, MAX_REPORT_BYTES)
                record["hashes"]["pip-audit.json"] = _digest(observed)
                checked, vulnerabilities, skipped = _counts(observed)
                record.update(
                    checked_packages=checked,
                    vulnerabilities=vulnerabilities,
                    skipped_packages=skipped,
                )
        report_raw = _capture(report, MAX_REPORT_BYTES)
        record["hashes"]["pip-audit.json"] = _digest(report_raw)
        checked, vulnerabilities, skipped = _counts(report_raw)
        if (
            compared.get("report_sha256") != record["hashes"]["pip-audit.json"]
            or checked != record["expected_packages"]
        ):
            raise ValueError("coverage does not bind the complete report")
        record.update(
            {
                "checked_packages": checked,
                "vulnerabilities": vulnerabilities,
                "skipped_packages": skipped,
            }
        )
        # A result must correspond to the inputs exported, not a changing checkout.
        if (
            any(
                _capture(root / filename, MAX_INPUT_BYTES) != raw
                or _capture(output / filename, MAX_INPUT_BYTES) != raw
                for filename, raw in sources.items()
            )
            or _digest(_capture(requirements, MAX_REPORT_BYTES))
            != record["hashes"]["requirements.txt"]
            or _digest(_capture(inventory, MAX_REPORT_BYTES)) != record["hashes"]["inventory.json"]
            or _digest(_capture(coverage, MAX_REPORT_BYTES)) != record["hashes"]["coverage.json"]
        ):
            raise ValueError("checkout changed during the audit")
        if skipped or not checked or record["audit_exit_code"] != (1 if vulnerabilities else 0):
            raise ValueError("audit did not complete consistently")
        result = 1 if vulnerabilities else 0
        record["status"] = "known_vulnerabilities" if result else "no_known_vulnerabilities"
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.TimeoutExpired,
    ) as exc:
        record["failed_stage"] = stage
        record["error_type"] = type(exc).__name__
    finally:
        record["finished_at"] = datetime.now(timezone.utc).isoformat()
        (output / "audit-record.json").write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    parser.add_argument("--uv", default="uv", help="trusted uv executable")
    parser.add_argument("--scope", choices=("runtime", "build"), default="runtime")
    args = parser.parse_args(argv)
    try:
        result = audit(args.root, args.out, uv=args.uv, scope=args.scope)
    except OSError as exc:
        parser.exit(2, f"cannot create new audit output: {type(exc).__name__}\n")
    print(
        {
            0: "No known vulnerabilities found in the checked inventory.",
            1: "Known vulnerabilities found; inspect the retained report.",
            2: "Audit incomplete; do not treat this as a security pass.",
        }[result]
    )
    return result


if __name__ == "__main__":
    raise SystemExit(main())
