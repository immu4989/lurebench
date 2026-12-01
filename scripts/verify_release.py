"""Check static release identity without importing package code.

Trusted-source consistency check only: not runtime evaluation, a full CFF or
Markdown validator, publisher authentication or release authorization.
"""

from __future__ import annotations

import argparse
import ast
import re
import tomllib
from pathlib import Path

MAX_INPUT_BYTES = 1024 * 1024
VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def _read(path: Path) -> str:
    if not path.is_file():
        raise ValueError("release input is missing or nonregular")
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("release input exceeds byte limit")
    return raw.decode("utf-8")


def _package_version(path: Path) -> str:
    tree = ast.parse(_read(path), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if any((a.asname or a.name.split(".")[0]) == "__version__" for a in node.names):
                raise ValueError("package version cannot be imported")
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)
        ):
            if node.name == "__version__":
                raise ValueError("package version has another binding")
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == "__version__":
            raise ValueError("package version has a pattern binding")
        if isinstance(node, ast.MatchMapping) and node.rest == "__version__":
            raise ValueError("package version has a pattern binding")
    writes = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Name)
        and node.id == "__version__"
        and isinstance(node.ctx, (ast.Store, ast.Del))
    ]
    declarations = []
    for node in tree.body:
        if isinstance(node, ast.AnnAssign):
            target = node.target
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        else:
            continue
        if isinstance(target, ast.Name) and target.id == "__version__":
            declarations.append(node)
    if len(writes) != 1 or len(declarations) != 1:
        raise ValueError("package needs one top-level literal __version__ declaration")
    value = declarations[0].value
    if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
        raise ValueError("package version must be a literal string")
    return value.value


def _citation_version(raw: str, version: str) -> None:
    # Narrow block-style CFF profile; do not pretend this is a YAML parser.
    if re.search(r"(?m)^(?:---|\.\.\.)(?:[ \t]|$)", raw):
        raise ValueError("explicit YAML documents are outside release profile")
    fields = re.findall(r"""(?m)^(?:version|"version"|'version')[ \t]*:[ \t]*(.*)$""", raw)
    valid = {version, '"' + version + '"', "'" + version + "'"}
    if len(fields) != 1 or fields[0].strip() not in valid:
        raise ValueError("CITATION.cff needs one matching literal version scalar")


def verify(tag: str, root: Path) -> str:
    if not isinstance(tag, str) or len(tag) > 64 or not re.fullmatch("v" + VERSION, tag):
        raise ValueError("release tag must use canonical ASCII vMAJOR.MINOR.PATCH")
    data = tomllib.loads(_read(root / "pyproject.toml"))
    project = data.get("project")
    if not isinstance(project, dict):
        raise ValueError("pyproject.toml lacks a project table")
    name, version = project.get("name"), project.get("version")
    if (
        name not in ("lurebench", "lurescope")
        or not isinstance(version, str)
        or not re.fullmatch(VERSION, version)
    ):
        raise ValueError("project identity is outside the stable release profile")
    dynamic = project.get("dynamic", [])
    if (
        not isinstance(dynamic, list)
        or any(not isinstance(v, str) for v in dynamic)
        or {"name", "version"} & set(dynamic)
    ):
        raise ValueError("release identity must be statically declared")
    if tag != "v" + version:
        raise ValueError("release tag does not match project version")
    if _package_version(root / name / "__init__.py") != version:
        raise ValueError("package version does not match project version")
    _citation_version(_read(root / "CITATION.cff"), version)
    readme = _read(root / "README.md")
    badges = re.findall(r"https://img\.shields\.io/badge/version-([^-\s)]+)-", readme)
    if badges != [version]:
        raise ValueError("README needs one matching static version badge")
    headings = re.findall(
        rf"(?m)^## {re.escape(version)}(?:[ \t].*)?$", _read(root / "CHANGELOG.md")
    )
    if len(headings) != 1:
        raise ValueError("CHANGELOG needs one heading for the release version")
    return version


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--root", type=Path, default=Path(__file__).parents[1])
    args = parser.parse_args(argv)
    try:
        version = verify(args.tag, args.root.resolve())
    except (OSError, ValueError, SyntaxError, RecursionError) as exc:
        parser.exit(1, "release identity check failed: " + type(exc).__name__ + "\n")
    print(f"verified release metadata for {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
