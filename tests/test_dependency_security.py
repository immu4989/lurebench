"""Check all universal lock variants, including extras not installed in CI."""

from pathlib import Path

import pytest
from packaging.utils import canonicalize_name
from packaging.version import Version

from lurebench import _optional
from lurebench.data import load_core
from lurebench.detectors.binoculars import BinocularsDetector
from lurebench.detectors.llama_guard import LlamaGuardDetector
from lurebench.hub import push

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 (pytest dependency)
    import tomli as tomllib


def test_lock_security_floors():
    with (Path(__file__).parents[1] / "uv.lock").open("rb") as data:
        packages = tomllib.load(data)["package"]
    versions = {}
    for package in packages:
        name = canonicalize_name(package["name"])
        versions.setdefault(name, set()).add(Version(package["version"]))

    # GHSA-4j2p-28q2-5m79: review upstream remediation before reintroducing.
    assert "accelerate" not in versions
    floors = {
        "certifi": "2026.10.19",
        "filelock": "4.3.0",
        "httpx2": "2.12.0",
        "setuptools": "84.1.0",
        "transformers": "5.25.0",
        "urllib3": "2.8.0",
    }
    for name, floor in floors.items():
        assert min(versions[name]) >= Version(floor), (name, versions[name])


@pytest.mark.parametrize(
    "entrypoint,extra",
    [
        (load_core, "hub"),
        (lambda: push("unused", "unused"), "hub"),
        (BinocularsDetector, "binoculars"),
        (LlamaGuardDetector, "llamaguard"),
    ],
)
def test_unsupported_extras_give_actionable_error(monkeypatch, entrypoint, extra):
    monkeypatch.setattr(_optional, "version_info", (3, 10))
    with pytest.raises(ImportError, match=r"Python >=3\.11") as exc:
        entrypoint()
    assert f"lurebench[{extra}]" in str(exc.value)
