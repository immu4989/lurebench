"""Check the requirements pip sees, not only the versions selected by uv."""

import os
import tarfile
import zipfile
from collections import Counter
from email import message_from_bytes
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

ROOT = Path(__file__).parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
EXTRAS = PROJECT["optional-dependencies"]


def _metadata(directory):
    (wheel,) = directory.glob("*.whl")
    (archive,) = directory.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as dist:
        (member,) = (n for n in dist.namelist() if n.endswith(".dist-info/METADATA"))
        yield message_from_bytes(dist.read(member))
    with tarfile.open(archive) as dist:
        (member,) = (n for n in dist if n.name.count("/") == 1 and n.name.endswith("/PKG-INFO"))
        assert member.isfile()
        yield message_from_bytes(dist.extractfile(member).read())


def _active(requirements, extra, python):
    env = {"extra": extra, "python_version": python, "python_full_version": python + ".0"}
    return Counter(
        (canonicalize_name(req.name), frozenset(req.extras), req.specifier, req.url)
        for req in map(Requirement, requirements)
        if not req.marker or req.marker.evaluate(env)
    )


@pytest.mark.parametrize("python", ["3.10", "3.11", "3.12", "3.13"])
def test_install_requirements(python):
    # Optional local post-build check, mandatory in CI's distribution job.
    directory = os.environ.get("LURE_DIST_DIR")
    built = list(_metadata(Path(directory))) if directory is not None else []
    for metadata in built:
        assert metadata["Name"] == PROJECT["name"]
        assert metadata["Version"] == PROJECT["version"]
        assert metadata["Requires-Python"] == PROJECT["requires-python"]
        assert Counter(metadata.get_all("Provides-Extra", [])) == Counter(EXTRAS.keys())
    for extra in ("", *EXTRAS):
        expected = _active([*PROJECT["dependencies"], *EXTRAS.get(extra, [])], extra, python)
        for metadata in built:
            actual = _active(metadata.get_all("Requires-Dist", []), extra, python)
            assert actual == expected, (extra, python)
        _check_policy(extra, python, expected)


def _floor(specifiers, minimum):
    # Permit tighter minimums without weakening protection during upgrades.
    assert any(
        s.operator in {">=", ">", "==", "~="} and "*" not in s.version
        and Version(s.version) >= Version(minimum)
        for s in specifiers
    ), (specifiers, minimum)


def _check_policy(extra, python, requirements):
    active = {name: spec for name, _, spec, _ in requirements}
    assert "accelerate" not in active
    if not extra:
        assert not active  # dependency-free core
    if extra in {"dev", "generate", "openai", "all"}:
        _floor(active["certifi"], "2026.10.19")
    if extra == "dev":
        _floor(active["urllib3"], "2.8.0")
    if extra in {"openai", "all"}:
        _floor(active["httpx2"], "2.12.0")

    if python == "3.10":
        assert not {"torch", "transformers", "filelock", "huggingface-hub"}.intersection(active)
        if extra in {"llamaguard", "hub", "binoculars"}:
            assert not active
    elif extra in {"llamaguard", "hub", "binoculars", "all"}:
        _floor(active["certifi"], "2026.10.19")
        _floor(active["filelock"], "4.3.0")
        _floor(active["httpx2"], "2.12.0")
        if extra != "hub":
            _floor(active["transformers"], "5.25.0")
            _floor(active["setuptools"], "84.1.0")
            assert "torch" in active
        if extra in {"hub", "all"}:
            _floor(active["huggingface-hub"], "1.0")
