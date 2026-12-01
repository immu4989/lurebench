"""Build trusted local source with a separate hash-pinned tool environment.

Does not publish, authenticate dependencies, or sandbox build backend code.
Only the repositories' reviewed static build profiles are supported.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

UV_VERSION = "0.12.3"
MAX_INPUT_BYTES = 1024 * 1024
STAGE_TIMEOUT = 300
PROFILES = {
    "lurebench": ("hatchling.build", "hatchling"),
    "lurescope": ("setuptools.build_meta", "setuptools"),
}
INVENTORY_CODE = """
import importlib.metadata as m, json, pathlib, sys
root = pathlib.Path(sys.prefix).resolve()
if sys.prefix == sys.base_prefix:
    raise ValueError("build interpreter is not isolated")
items = []
for d in m.distributions():
    if not pathlib.Path(d.locate_file("")).resolve().is_relative_to(root):
        raise ValueError("build tool is outside environment")
    items.append({"name": d.metadata["Name"], "version": d.version})
print(json.dumps(items, sort_keys=True))
"""


def capture(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("build input must be a regular nonsymlink file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if not raw or len(raw) > MAX_INPUT_BYTES:
        raise ValueError("build input exceeds byte profile")
    return raw


def pins(raw: bytes) -> dict[str, str]:
    result, pending = {}, ""
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        continuing = line.endswith("\\")
        pending += " " + (line[:-1] if continuing else line)
        if continuing:
            continue
        match = re.fullmatch(
            r" ([a-z0-9]+(?:-[a-z0-9]+)*)==([0-9]+(?:\.[0-9]+)*)"
            r"((?:\s+--hash=sha256:[0-9a-f]{64})+)",
            pending,
        )
        if not match or match[1] in result:
            raise ValueError("build lock needs unique exact public pins and SHA-256 hashes")
        result[match[1]] = match[2]
        pending = ""
        if len(result) > 100:
            raise ValueError("build tool inventory exceeds profile")
    if pending or not result:
        raise ValueError("build lock is empty or has an unfinished continuation")
    return result


def environment() -> dict[str, str]:
    # Explicit flags and a clean Python/uv/pip override surface avoid ambient
    # editable environments, alternate indexes and disabled hash verification.
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("UV_", "PIP_", "PYTHON"))
        and key not in {"VIRTUAL_ENV", "CONDA_PREFIX"}
    }


def _stage(command, work, name, *, env, cwd):
    with (work / (name + ".stdout.txt")).open("xb") as stdout:
        with (work / (name + ".stderr.txt")).open("xb") as stderr:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdout=stdout,
                stderr=stderr,
                timeout=STAGE_TIMEOUT,
                check=False,
            )
    if result.returncode:
        raise ValueError("build stage failed: " + name)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def profile(inputs: dict[str, bytes]) -> tuple[str, str, dict[str, str]]:
    """Validate the static backend/hashed-inventory profile without tools or writes."""
    project = tomllib.loads(inputs["pyproject.toml"].decode("utf-8"))
    metadata, system = project.get("project"), project.get("build-system")
    if not isinstance(metadata, dict) or not isinstance(system, dict):
        raise ValueError("build metadata must contain project and build-system tables")
    name, project_version = metadata.get("name"), metadata.get("version")
    if not isinstance(name, str) or name not in PROFILES:
        raise ValueError("unsupported build project")
    if (
        not isinstance(project_version, str)
        or len(project_version) > 64
        or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", project_version)
    ):
        raise ValueError("build project must have a canonical stable version")
    backend, dependency = PROFILES[name]
    if project.get("build-system", {}).get("build-backend") != backend:
        raise ValueError("build backend differs from reviewed profile")
    if "backend-path" in project["build-system"]:
        raise ValueError("in-tree build backends are outside profile")
    expected = pins(inputs["build-requirements.txt"])
    requested = [
        line.strip()
        for line in inputs["build-requirements.in"].decode().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if dependency not in expected or requested != [dependency + "==" + expected[dependency]]:
        raise ValueError("backend request differs from locked tool inventory")
    requirements = system.get("requires")
    if (
        not isinstance(requirements, list)
        or len(requirements) != 1
        or not isinstance(requirements[0], str)
        or len(requirements[0]) > 128
    ):
        raise ValueError("build-system requires must declare the selected backend only")
    requirement = re.fullmatch(
        re.escape(dependency) + r"(?:(==|>=)([0-9]+(?:\.[0-9]+)*))?", requirements[0]
    )
    if not requirement:
        raise ValueError("build requirement is outside the reviewed static profile")
    if requirement[1]:
        selected = tuple(int(v) for v in expected[dependency].split("."))
        required = tuple(int(v) for v in requirement[2].split("."))
        width = max(len(selected), len(required))
        selected += (0,) * (width - len(selected))
        required += (0,) * (width - len(required))
        if (requirement[1] == "==" and selected != required) or (
            requirement[1] == ">=" and selected < required
        ):
            raise ValueError("locked backend does not satisfy build-system requirement")
    return name, project_version, expected


def build(root: Path, work: Path, output: Path, *, uv="uv", wheelhouse: Path | None = None):
    root, work, output = root.resolve(), work.absolute(), output.absolute()
    if work.is_relative_to(root) or root.is_relative_to(work):
        raise ValueError("build work directory must be outside source tree")
    if output == root or root.is_relative_to(output) or output.is_relative_to(work):
        raise ValueError("invalid artifact output location")
    if work.exists() or work.is_symlink() or output.exists() or output.is_symlink():
        raise FileExistsError("build work and artifact directories must be new")
    if work.parent.is_symlink() or output.parent.is_symlink():
        raise ValueError("build output parents must not be symlinks")
    if wheelhouse is not None:
        wheelhouse = wheelhouse.absolute()
        if wheelhouse.is_symlink() or not wheelhouse.is_dir():
            raise ValueError("wheelhouse must be an existing local directory")
    inputs = {
        name: capture(root / name)
        for name in (
            "pyproject.toml",
            "build-requirements.in",
            "build-requirements.txt",
        )
    }
    name, project_version, expected = profile(inputs)
    work.mkdir(mode=0o700)
    env = environment()
    record = {
        "format": "lure-locked-build-v1",
        "status": "incomplete",
        "package": name,
        "python": sys.version.split()[0],
        "uv": UV_VERSION,
        "inputs": {key: _digest(value) for key, value in inputs.items()},
        "expected_packages": expected,
        "stage": "frontend",
        "limitations": [
            "trusted-build-code-not-a-sandbox",
            "hashes-not-publisher-authentication",
            "runtime-lock-excludes-this-build-inventory",
            "not-hermetic-or-independent-reproducible-build-evidence",
        ],
    }
    try:
        for filename, raw in inputs.items():
            (work / filename).write_bytes(raw)
        _stage([uv, "--version"], work, "frontend", env=env, cwd=work)
        frontend = capture(work / "frontend.stdout.txt").decode().strip()
        if not re.fullmatch(r"uv " + re.escape(UV_VERSION) + r"(?: \([^\n]+\))?", frontend):
            raise ValueError("build frontend version differs")
        record["stage"] = "create-environment"
        tool_env = work / "tool-env"
        _stage(
            [
                uv,
                "venv",
                "--no-config",
                "--no-project",
                "--no-python-downloads",
                "--python",
                sys.executable,
                str(tool_env),
            ],
            work,
            "create-environment",
            env=env,
            cwd=work,
        )
        python = tool_env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        record["stage"] = "install-tools"
        install = [
            uv,
            "pip",
            "install",
            "--no-config",
            "--no-cache",
            "--python",
            str(python),
            "--require-hashes",
            "--only-binary",
            ":all:",
            "--strict",
            "-r",
            str(work / "build-requirements.txt"),
        ]
        if wheelhouse is None:
            install += [
                "--default-index",
                "https://pypi.org/simple",
                "--keyring-provider",
                "disabled",
            ]
        else:
            install += ["--no-index", "--find-links", str(wheelhouse), "--offline"]
        _stage(install, work, "install-tools", env=env, cwd=work)
        record["stage"] = "inventory"
        _stage([str(python), "-I", "-c", INVENTORY_CODE], work, "inventory", env=env, cwd=work)
        rows = json.loads(capture(work / "inventory.stdout.txt"))
        actual = {}
        if not isinstance(rows, list) or len(rows) != len(expected):
            raise ValueError("installed build inventory differs")
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"name", "version"}:
                raise ValueError("invalid installed build inventory")
            if not isinstance(row["name"], str) or not isinstance(row["version"], str):
                raise ValueError("invalid installed build identity")
            normalized = re.sub(r"[-_.]+", "-", row["name"]).lower()
            if normalized in actual:
                raise ValueError("duplicate installed build tool")
            actual[normalized] = row["version"]
        if actual != expected:
            raise ValueError("installed build inventory differs")
        record["installed_packages"] = actual
        record["stage"] = "build"
        staged = work / "dist"
        _stage(
            [
                uv,
                "build",
                "--no-config",
                "--offline",
                "--no-sources",
                "--no-python-downloads",
                "--no-build-isolation",
                "--python",
                str(python),
                "--out-dir",
                str(staged),
                str(root),
            ],
            work,
            "build",
            env=env,
            cwd=work,
        )
        for filename, raw in inputs.items():
            if capture(root / filename) != raw:
                raise ValueError("build inputs changed during execution")
        artifacts = sorted(p for p in staged.iterdir() if p.name != ".gitignore")
        version = project_version
        expected_names = {f"{name}-{version}.tar.gz", f"{name}-{version}-py3-none-any.whl"}
        if {p.name for p in artifacts} != expected_names or any(
            p.is_symlink() or not p.is_file() or p.stat().st_size > 64 * 1024 * 1024
            for p in artifacts
        ):
            raise ValueError("unexpected built artifact set")
        record["stage"] = "artifact-gates"
        for artifact in artifacts:
            scripts = (
                ["check_wheel_integrity.py", "check_mandate_wheel.py"]
                if artifact.suffix == ".whl"
                else ["check_source_distribution.py"]
            )
            for script in scripts:
                _stage(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        str(root / "scripts" / script),
                        str(artifact),
                        "--package",
                        name,
                        "--root",
                        str(root),
                    ],
                    work,
                    script,
                    env=env,
                    cwd=work,
                )
        record["stage"] = "copy-artifacts"
        output.mkdir(mode=0o700)
        record["artifacts"] = {}
        for artifact in artifacts:
            raw = artifact.read_bytes()
            with (output / artifact.name).open("xb") as target:
                target.write(raw)
            record["artifacts"][artifact.name] = {"sha256": _digest(raw), "bytes": len(raw)}
        record.update(status="complete", stage="complete")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        record["error_type"] = type(exc).__name__
        return 1
    finally:
        (work / "build-record.json").write_text(
            json.dumps(record, sort_keys=True, indent=2, allow_nan=False) + "\n",
            encoding="utf-8",
        )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--uv", default="uv")
    parser.add_argument("--wheelhouse", type=Path)
    args = parser.parse_args(argv)
    try:
        result = build(
            args.root, args.work_dir, args.out_dir, uv=args.uv, wheelhouse=args.wheelhouse
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, "locked build preflight failed: " + type(exc).__name__ + "\n")
    if result:
        parser.exit(1, "locked build incomplete; inspect retained stage logs\n")
    print("verified hash-pinned build environment and artifact gates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
