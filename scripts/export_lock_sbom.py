"""Export and reconcile a universal public-PyPI lock projection in CycloneDX 1.5.

Trusted checkout/tool inputs only; no project imports, dependency installs or
network requests. Not a complete installed-product SBOM or authenticity check.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import quote

UV_VERSION = "0.12.3"
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_BOM_BYTES = 16 * 1024 * 1024
MAX_PACKAGES = 5000
MAX_RELATIONSHIPS = 50000
FORMAT = "lure-lock-sbom-coverage-v1"


def _capture(path, limit):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("missing, nonregular or oversized supply-chain input")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("empty or oversized supply-chain input")
    return raw


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _encode(value):
    return (
        json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, indent=2) + "\n"
    ).encode("utf-8")


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def finite(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("nonfinite JSON number")
        return result

    def reject(_value):
        raise ValueError("nonstandard JSON constant")

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=unique, parse_float=finite, parse_constant=reject
    )


def _identity(package):
    name, version = package["name"], package["version"]
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,199}", name)
        or not isinstance(version, str)
        or not re.fullmatch(r"[A-Za-z0-9.!+_-]{1,100}", version)
    ):
        raise ValueError("unsupported lock package name/version")
    return name, version


def _lock(project_raw, lock_raw):
    project = tomllib.loads(project_raw.decode("utf-8"))["project"]
    root_id = _identity(project)
    lock = tomllib.loads(lock_raw.decode("utf-8"))
    packages = lock["package"]
    if not isinstance(packages, list) or not 1 <= len(packages) <= MAX_PACKAGES:
        raise ValueError("unsupported lock package count")
    nodes = {}
    roots = 0
    for package in packages:
        identity = _identity(package)
        if identity in nodes:
            raise ValueError("duplicate lock package identity")
        if package["source"] == {"editable": "."} and identity == root_id:
            roots += 1
        elif package["source"] != {"registry": "https://pypi.org/simple"}:
            raise ValueError("only the local root and public PyPI sources are supported")
        nodes[identity] = package
    if roots != 1:
        raise ValueError("exactly one version-matched editable root is required")
    by_name = {}
    for identity in nodes:
        by_name.setdefault(identity[0], []).append(identity)
    graph = {}
    examined = 0
    for identity, package in nodes.items():
        if not isinstance(package.get("dependencies", []), list):
            raise ValueError("unsupported dependency list")
        declared = list(package.get("dependencies", []))
        for field in ("optional-dependencies", "dev-dependencies"):
            for group in package.get(field, {}).values():
                if not isinstance(group, list):
                    raise ValueError("unsupported lock dependency group")
                declared.extend(group)
        targets = set()
        for dependency in declared:
            examined += 1
            if examined > MAX_RELATIONSHIPS:
                raise ValueError("lock dependency work exceeds its limit")
            matches = [
                key
                for key in by_name.get(dependency["name"], [])
                if "version" not in dependency or key[1] == dependency["version"]
            ]
            if len(matches) != 1:
                raise ValueError("missing or ambiguous lock dependency target")
            targets.add(matches[0])
        graph[identity] = targets
    return root_id, nodes, graph


def reconcile(project_raw, lock_raw, bom_raw):
    root_id, nodes, expected_graph = _lock(project_raw, lock_raw)
    bom = _json(bom_raw)
    if (
        bom["bomFormat"] != "CycloneDX"
        or bom["specVersion"] != "1.5"
        or type(bom["version"]) is not int
        or bom["version"] != 1
    ):
        raise ValueError("expected the pinned CycloneDX 1.5 export profile")
    metadata = bom["metadata"]
    if metadata["tools"] != [
        {"vendor": "Astral Software Inc.", "name": "uv", "version": UV_VERSION},
    ]:
        raise ValueError("SBOM tool declaration does not match the pinned exporter")
    root = metadata["component"]
    if _identity(root) != root_id:
        raise ValueError("SBOM root does not match the project")
    components = bom["components"]
    if not isinstance(components, list) or len(components) != len(nodes) - 1:
        raise ValueError("SBOM component count differs from the lock")
    references, identities = {}, {}
    for component in [root, *components]:
        identity = _identity(component)
        reference = component["bom-ref"]
        if (
            not isinstance(reference, str)
            or not 1 <= len(reference) <= 512
            or any(ord(char) < 32 or ord(char) == 127 for char in reference)
            or reference in references
            or identity in identities
        ):
            raise ValueError("invalid or duplicate component identity/reference")
        if component["type"] != "library" or identity not in nodes:
            raise ValueError("unexpected component")
        if identity != root_id:
            expected_purl = "pkg:pypi/" + identity[0] + "@" + quote(identity[1], safe="")
            if component.get("purl") != expected_purl:
                raise ValueError("component PURL differs from its package identity")
        references[reference] = identity
        identities[identity] = component
    if set(identities) != set(nodes):
        raise ValueError("SBOM inventory does not cover the lock exactly")
    dependencies = bom["dependencies"]
    if not isinstance(dependencies, list) or len(dependencies) != len(nodes):
        raise ValueError("SBOM dependency node coverage is incomplete")
    graph = {}
    for dependency in dependencies:
        if not isinstance(dependency, dict) or set(dependency) - {"ref", "dependsOn"}:
            raise ValueError("unsupported dependency edge fields")
        reference = dependency["ref"]
        if reference not in references or reference in graph:
            raise ValueError("unknown or duplicate dependency node")
        targets = dependency.get("dependsOn", [])
        if (
            not isinstance(targets, list)
            or any(not isinstance(item, str) for item in targets)
            or len(set(targets)) != len(targets)
            or not set(targets) <= references.keys()
        ):
            raise ValueError("unknown or duplicate dependency target")
        graph[reference] = {references[item] for item in targets}
        if graph[reference] != expected_graph[references[reference]]:
            raise ValueError("dependency edges differ from the lock projection")
    projection = [
        {
            "name": name,
            "version": version,
            "dependencies": [
                {"name": child[0], "version": child[1]}
                for child in sorted(expected_graph[(name, version)])
            ],
        }
        for name, version in sorted(nodes)
    ]
    return {
        "format": FORMAT,
        "status": "complete_lock_projection",
        "uv_version": UV_VERSION,
        "root": {"name": root_id[0], "version": root_id[1]},
        "scope": "universal public-PyPI lock; union of all recorded extras/groups and markers",
        "components_including_root": len(nodes),
        "dependency_edges": sum(len(edges) for edges in expected_graph.values()),
        "hashes": {
            "pyproject.toml": _digest(project_raw),
            "uv.lock": _digest(lock_raw),
            "lock-sbom.cdx.json": _digest(bom_raw),
            "canonical_lock_projection": _digest(_encode(projection)),
        },
        "limitations": [
            "not_an_installed_environment_container_or_complete_product_inventory",
            "conditional_edges_are_a_union_not_a_single_environment_dependency_resolution",
            "lock_declarations_do_not_prove_actual_artifact_contents_or_runtime_reachability",
            "does_not_validate_environment_marker_semantics_or_full_cyclonedx_schema",
            "component_licenses_producers_and_artifact_hashes_not_verified",
            "no_author_signature_or_independently_trusted_provenance",
            "no_vulnerability_scan_or_government_minimum_elements_compliance_claim",
        ],
    }


def _write_new(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)


def verify(root, output):
    project_raw = _capture(root / "pyproject.toml", MAX_INPUT_BYTES)
    lock_raw = _capture(root / "uv.lock", MAX_INPUT_BYTES)
    bom_raw = _capture(output / "lock-sbom.cdx.json", MAX_BOM_BYTES)
    coverage_raw = _capture(output / "coverage.json", 1024 * 1024)
    observed = _json(coverage_raw)
    expected = reconcile(project_raw, lock_raw, bom_raw)
    if (
        _capture(root / "pyproject.toml", MAX_INPUT_BYTES) != project_raw
        or _capture(root / "uv.lock", MAX_INPUT_BYTES) != lock_raw
        or _capture(output / "lock-sbom.cdx.json", MAX_BOM_BYTES) != bom_raw
        or _capture(output / "coverage.json", 1024 * 1024) != coverage_raw
    ):
        raise ValueError("inputs changed during read-only verification")
    return _encode(observed) == _encode(expected)


def export(root, output, *, uv="uv"):
    root = root.resolve(strict=True)
    output = output.absolute()
    if output.parent.is_symlink():
        raise ValueError("output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    stage = "inputs"
    try:
        project_raw = _capture(root / "pyproject.toml", MAX_INPUT_BYTES)
        lock_raw = _capture(root / "uv.lock", MAX_INPUT_BYTES)
        _lock(project_raw, lock_raw)  # Refuse private/local/Git sources before invoking a tool.
        stage = "tool-version"
        version = subprocess.run(
            [uv, "--version"], cwd=root, capture_output=True, timeout=10, check=False
        )
        if version.returncode or not re.fullmatch(
            rb"uv 0\.12\.3(?: \([^\r\n]{1,200}\))?\r?\n?", version.stdout
        ):
            raise ValueError("use the reviewed uv 0.12.3 exporter")
        stage = "export"
        destination = output / "lock-sbom.cdx.json"
        _write_new(output / "tool-version.txt", version.stdout)
        with (
            open(output / "export.stdout.txt", "xb") as stdout,
            open(output / "export.stderr.txt", "xb") as stderr,
        ):
            result = subprocess.run(
                [
                    uv,
                    "export",
                    "--locked",
                    "--offline",
                    "--all-extras",
                    "--all-groups",
                    "--format",
                    "cyclonedx1.5",
                    "--preview-features",
                    "sbom-export",
                    "--output-file",
                    str(destination),
                ],
                cwd=root,
                stdout=stdout,
                stderr=stderr,
                timeout=240,
                check=False,
            )
        if result.returncode:
            raise ValueError("offline locked export failed")
        stage = "reconciliation"
        bom_raw = _capture(destination, MAX_BOM_BYTES)
        report = reconcile(project_raw, lock_raw, bom_raw)
        if (
            _capture(root / "pyproject.toml", MAX_INPUT_BYTES) != project_raw
            or _capture(root / "uv.lock", MAX_INPUT_BYTES) != lock_raw
            or _capture(destination, MAX_BOM_BYTES) != bom_raw
        ):
            raise ValueError("export inputs changed during verification")
        _write_new(output / "coverage.json", _encode(report))
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        subprocess.SubprocessError,
    ) as exc:
        _write_new(
            output / "failure.json",
            _encode(
                {
                    "format": FORMAT,
                    "status": "incomplete",
                    "stage": stage,
                    "error_type": type(exc).__name__,
                }
            ),
        )
        return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--uv", default="uv")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--out", type=Path)
    action.add_argument("--verify", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.verify:
            return 0 if verify(args.root, args.verify) else 1
        return export(args.root, args.out, uv=args.uv)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        subprocess.SubprocessError,
    ) as exc:
        print("lock SBOM check failed: " + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
