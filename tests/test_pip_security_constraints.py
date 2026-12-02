"""Opt-in offline pip resolver checks; synthetic wheels are never installed."""
import json
import os
import subprocess
import tomllib
import zipfile
from pathlib import Path

import pytest
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
CONSTRAINTS = ROOT / PROJECT["project"]["name"] / "security-constraints.txt"
PIP_PYTHON = os.environ.get("LURE_PIP_PYTHON")
pytestmark = pytest.mark.skipif(not PIP_PYTHON, reason="set LURE_PIP_PYTHON to an approved pip interpreter")


def _wheel(directory, name, version, dependencies=()):
    normalized = name.replace("-", "_")
    info = f"{normalized}-{version}.dist-info"
    target = directory / f"{normalized}-{version}-py3-none-any.whl"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
    metadata += "".join(f"Requires-Dist: {item}\n" for item in dependencies)
    with zipfile.ZipFile(target, "w") as wheel:
        wheel.writestr(info + "/METADATA", metadata + "\n")
        wheel.writestr(info + "/WHEEL",
                       "Wheel-Version: 1.0\nGenerator: synthetic-test-only\n"
                       "Root-Is-Purelib: true\nTag: py3-none-any\n")
        wheel.writestr(info + "/RECORD", "")
    return target


def _resolve(tmp_path, requirement, *, constrained=True):
    command = [PIP_PYTHON, "-m", "pip", "--isolated", "--disable-pip-version-check",
               "install", "--dry-run", "--ignore-installed", "--no-cache-dir",
               "--no-index", "--find-links", str(tmp_path), "--report", "-", "--quiet"]
    if constrained:
        command.extend(["--constraint", str(CONSTRAINTS)])
    return subprocess.run([*command, requirement], capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("text", PROJECT["tool"]["uv"]["constraint-dependencies"])
def test_pip_rejects_old_direct_and_transitive_pins_and_accepts_floor(tmp_path, text):
    requirement = Requirement(text)
    floor, = requirement.specifier
    _wheel(tmp_path, requirement.name, "0.0.1")
    _wheel(tmp_path, requirement.name, floor.version)
    old = requirement.name + "==0.0.1"
    # Establish that the rejected version is available, not just missing.
    assert _resolve(tmp_path, old, constrained=False).returncode == 0
    for requested in (old, "lure-synthetic-parent"):
        if requested == "lure-synthetic-parent":
            _wheel(tmp_path, requested, "1.0", (old,))
        rejected = _resolve(tmp_path, requested)
        assert rejected.returncode != 0
        assert "ResolutionImpossible" in rejected.stderr
    accepted = _resolve(tmp_path, requirement.name + "==" + floor.version)
    assert accepted.returncode == 0, accepted.stderr
    report = json.loads(accepted.stdout)
    assert [(r["metadata"]["name"], r["metadata"]["version"]) for r in report["install"]] == [
        (requirement.name, floor.version)]


def test_constraints_do_not_install_unrequested_packages(tmp_path):
    _wheel(tmp_path, "lure-synthetic-empty", "1.0")
    result = _resolve(tmp_path, "lure-synthetic-empty")
    assert result.returncode == 0, result.stderr
    assert [r["metadata"]["name"] for r in json.loads(result.stdout)["install"]] == [
        "lure-synthetic-empty"]
