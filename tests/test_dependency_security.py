"""Prevent known vulnerable optional dependency resolution from returning."""

import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).parents[1]


def test_pip_policy_is_required_before_ci_and_release_packaging():
    for filename, following in (("ci.yml", "Build distributions"),
                                ("release.yml", "Build and verify distributions")):
        source = (ROOT / ".github" / "workflows" / filename).read_text()
        marker = "      - name: Verify explicit pip security policy\n"
        assert source.count(marker) == 1
        body = source.split(marker, 1)[1].split("      - name:", 1)[0]
        for required in ("--from pip==26.3", "--with pytest==9.1.1",
                         "--with packaging==26.3", 'LURE_PIP_PYTHON="$policy_python"',
                         '"$policy_python" -I -m pytest -q',
                         "tests/test_dependency_security.py "
                         "tests/test_pip_security_constraints.py"):
            assert required in body
        assert "if:" not in body and "continue-on-error" not in body
        assert "||" not in body and "--no-deps" not in body
        assert source.index(marker) < source.index("      - name: " + following)


def test_packaged_pip_constraints_match_reviewed_uv_security_floors():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    package = project["project"]["name"]
    source = ROOT / package / "security-constraints.txt"
    lines = [line for line in source.read_text().splitlines() if line and not line.startswith("#")]
    expected = project["tool"]["uv"]["constraint-dependencies"]
    assert lines == sorted(set(lines))
    assert set(lines) == set(expected)
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    for line in lines:
        requirement = Requirement(line)
        assert not requirement.extras and requirement.marker is None and requirement.url is None
        assert len(list(requirement.specifier)) == 1
        specifier, = requirement.specifier
        assert specifier.operator == ">="
        assert Version(specifier.version).is_prerelease is False
        versions = [p["version"] for p in lock["package"] if p["name"] == requirement.name]
        assert versions and all(version in requirement.specifier for version in versions)



@pytest.mark.parametrize(("name", "minimum"), [
    ("httpx2", "2.12.0"), ("urllib3", "2.8.0"), ("certifi", "2026.10.19"),
    ("filelock", "4.3.0"), ("setuptools", "84.1.0"), ("transformers", "5.25.0"),
])
def test_optional_dependency_security_floor_and_lock_agree(name, minimum):
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    assert f"{name}>={minimum}" in project["tool"]["uv"]["constraint-dependencies"]
    assert {"name": name, "specifier": f">={minimum}"} in lock["manifest"]["constraints"]
    clients = [item for item in lock["package"] if item["name"] == name]
    assert clients
    assert all(Version(item["version"]) >= Version(minimum) for item in clients)
    assert project["project"]["dependencies"] == []


def test_transformers_floor_in_wheel_extras():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    expected = Requirement("transformers>=5.25.0")
    declaring_extras = set()
    for extra, dependencies in project["optional-dependencies"].items():
        for requirement in map(Requirement, dependencies):
            if requirement.name.lower() == expected.name:
                assert requirement == expected, extra
                declaring_extras.add(extra)
    assert declaring_extras == {"binoculars", "llamaguard", "llamaguard-cpu", "all"}


def test_llamaguard_cpu_matches_binoculars_without_accelerate():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    extras = project["optional-dependencies"]
    pair = ["torch>=2.0", "transformers>=5.25.0"]
    assert sorted(extras["llamaguard-cpu"]) == sorted(extras["binoculars"]) == pair
    for extra in ("llamaguard", "all"):
        assert {*pair, "accelerate>=0.26"} <= set(extras[extra])

    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    package = next(p for p in lock["package"] if p["name"] == project["name"])
    assert not package.get("dependencies")
    locked = package["optional-dependencies"]
    assert locked["llamaguard-cpu"] == locked["binoculars"] == [
        {"name": "torch"}, {"name": "transformers"}
    ]


def test_supported_python_baseline_and_ci_agree():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert project["project"]["requires-python"] == ">=3.11"
    assert "Programming Language :: Python :: 3.10" not in project["project"]["classifiers"]
    for workflow in ("ci.yml", "pypi-smoke.yml"):
        text = (ROOT / ".github" / "workflows" / workflow).read_text()
        assert 'python-version: ["3.11", "3.12", "3.13"]' in text
        assert '"3.10"' not in text
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "uv sync --locked" in ci
    assert "uv sync --frozen" not in ci
