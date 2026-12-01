"""Offline graph reconciliation and retained-evidence tests; no project imports."""

import copy
import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location("lock_sbom", ROOT / "scripts/export_lock_sbom.py")
sbom = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sbom)

PROJECT = b'[project]\nname = "example"\nversion = "1.0"\n'
LOCK = b"""
[[package]]
name = "example"
version = "1.0"
source = { editable = "." }
[package.optional-dependencies]
dev = [{ name = "alpha" }]
[[package]]
name = "alpha"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "beta", version = "2.0" }]
[[package]]
name = "beta"
version = "2.0"
source = { registry = "https://pypi.org/simple" }
"""


def fixture():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "metadata": {
            "tools": [{"vendor": "Astral Software Inc.", "name": "uv", "version": "0.12.3"}],
            "component": {
                "type": "library",
                "name": "example",
                "version": "1.0",
                "bom-ref": "root",
            },
        },
        "components": [
            {
                "type": "library",
                "name": "alpha",
                "version": "1.0",
                "bom-ref": "a",
                "purl": "pkg:pypi/alpha@1.0",
            },
            {
                "type": "library",
                "name": "beta",
                "version": "2.0",
                "bom-ref": "b",
                "purl": "pkg:pypi/beta@2.0",
            },
        ],
        "dependencies": [
            {"ref": "root", "dependsOn": ["a"]},
            {"ref": "a", "dependsOn": ["b"]},
            {"ref": "b"},
        ],
    }


def encode(value):
    return json.dumps(value).encode()


def test_exact_inventory_and_transitive_graph_pass():
    result = sbom.reconcile(PROJECT, LOCK, encode(fixture()))
    assert result["status"] == "complete_lock_projection"
    assert result["components_including_root"] == 3
    assert result["dependency_edges"] == 2
    assert result["hashes"]["uv.lock"] == sbom._digest(LOCK)
    assert "conditional_edges_are_a_union" in " ".join(result["limitations"])


@pytest.mark.parametrize(
    "defect",
    [
        "missing-component",
        "extra-component",
        "wrong-version",
        "wrong-purl",
        "duplicate-identity",
        "duplicate-ref",
        "missing-node",
        "duplicate-node",
        "missing-transitive-edge",
        "extra-edge",
        "duplicate-edge",
        "unknown-target",
        "wrong-root",
        "wrong-tool",
        "wrong-format",
        "boolean-version",
        "unexpected-edge-field",
    ],
)
def test_incomplete_or_substituted_graph_cannot_pass(defect):
    value = fixture()
    if defect == "missing-component":
        value["components"].pop()
    elif defect == "extra-component":
        value["components"].append(copy.deepcopy(value["components"][0]))
    elif defect == "wrong-version":
        value["components"][0]["version"] = "9.0"
    elif defect == "wrong-purl":
        value["components"][0]["purl"] = "pkg:pypi/unrelated@1.0"
    elif defect == "duplicate-identity":
        value["components"][1].update(name="alpha", version="1.0")
    elif defect == "duplicate-ref":
        value["components"][1]["bom-ref"] = "a"
    elif defect == "missing-node":
        value["dependencies"].pop()
    elif defect == "duplicate-node":
        value["dependencies"][2] = copy.deepcopy(value["dependencies"][1])
    elif defect == "missing-transitive-edge":
        value["dependencies"][1]["dependsOn"] = []
    elif defect == "extra-edge":
        value["dependencies"][0]["dependsOn"].append("b")
    elif defect == "duplicate-edge":
        value["dependencies"][0]["dependsOn"].append("a")
    elif defect == "unknown-target":
        value["dependencies"][1]["dependsOn"] = ["unknown"]
    elif defect == "wrong-root":
        value["metadata"]["component"]["name"] = "unrelated"
    elif defect == "wrong-tool":
        value["metadata"]["tools"][0]["version"] = "0.11.12"
    elif defect == "wrong-format":
        value["specVersion"] = "1.7"
    elif defect == "boolean-version":
        value["version"] = True
    else:
        value["dependencies"][0]["provides"] = []
    with pytest.raises(ValueError):
        sbom.reconcile(PROJECT, LOCK, encode(value))


def test_reordering_preserves_projection_but_not_raw_binding():
    original = fixture()
    changed = copy.deepcopy(original)
    changed["components"].reverse()
    changed["dependencies"].reverse()
    first = sbom.reconcile(PROJECT, LOCK, encode(original))
    second = sbom.reconcile(PROJECT, LOCK, encode(changed))
    assert (
        first["hashes"]["canonical_lock_projection"]
        == second["hashes"]["canonical_lock_projection"]
    )
    assert first["hashes"]["lock-sbom.cdx.json"] != second["hashes"]["lock-sbom.cdx.json"]


@pytest.mark.parametrize(
    "raw",
    [
        b'{"x":1,"x":2}',
        b'{"x":NaN}',
        b'{"x":1e999}',
        b'{"x":"\xff"}',
    ],
)
def test_malformed_json_has_controlled_rejection(raw):
    with pytest.raises(ValueError):
        sbom._json(raw)


@pytest.mark.parametrize(
    "replacement",
    [
        'source = { git = "https://private.invalid/project" }',
        'source = { registry = "https://private.invalid/simple" }',
        'source = { path = "../private" }',
    ],
)
def test_nonpublic_sources_are_rejected(replacement):
    changed = LOCK.replace(
        b'source = { registry = "https://pypi.org/simple" }', replacement.encode(), 1
    )
    with pytest.raises(ValueError, match="public PyPI"):
        sbom._lock(PROJECT, changed)


def test_missing_or_ambiguous_lock_targets_reject():
    missing = LOCK.replace(b'name = "beta", version = "2.0"', b'name = "absent"')
    with pytest.raises(ValueError, match="missing or ambiguous"):
        sbom._lock(PROJECT, missing)
    ambiguous = LOCK.replace(b'name = "beta", version = "2.0"', b'name = "beta"')
    ambiguous += (
        b'\n[[package]]\nname="beta"\nversion="3.0"\nsource={registry="https://pypi.org/simple"}\n'
    )
    with pytest.raises(ValueError, match="missing or ambiguous"):
        sbom._lock(PROJECT, ambiguous)


def test_relationship_budget_rejects_without_partial_result(monkeypatch):
    monkeypatch.setattr(sbom, "MAX_RELATIONSHIPS", 1)
    with pytest.raises(ValueError, match="work exceeds"):
        sbom._lock(PROJECT, LOCK)


@pytest.fixture
def root(tmp_path):
    directory = tmp_path / "root"
    directory.mkdir()
    (directory / "pyproject.toml").write_bytes(PROJECT)
    (directory / "uv.lock").write_bytes(LOCK)
    return directory


def fake_export(monkeypatch, *, version="0.12.3", code=0, mutate=None, failure=None):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if failure:
            raise failure
        if "--version" in command:
            return SimpleNamespace(returncode=0, stdout=("uv " + version + "\n").encode())
        assert {"--locked", "--offline", "--all-extras", "--all-groups"} <= set(command)
        assert "--preview-features" in command
        output = Path(command[command.index("--output-file") + 1])
        output.write_bytes(encode(fixture()))
        if mutate:
            mutate(Path(kwargs["cwd"]), output)
        return SimpleNamespace(returncode=code)

    monkeypatch.setattr(sbom.subprocess, "run", run)
    return calls


def test_export_is_read_only_reproducible_and_non_overwriting(monkeypatch, root, tmp_path):
    calls = fake_export(monkeypatch)
    output = tmp_path / "output"
    assert sbom.export(root, output) == 0
    before = {p.name: p.read_bytes() for p in output.iterdir()}
    assert sbom.verify(root, output)
    assert {p.name: p.read_bytes() for p in output.iterdir()} == before
    assert len(calls) == 2
    with pytest.raises(FileExistsError):
        sbom.export(root, output)
    assert len(calls) == 2
    assert (root / "uv.lock").read_bytes() == LOCK


@pytest.mark.parametrize("failure_mode", ["old-tool", "tool-failure", "timeout", "input-change"])
def test_failed_export_never_leaves_a_success_report(monkeypatch, root, tmp_path, failure_mode):
    options = {}
    if failure_mode == "old-tool":
        options["version"] = "0.11.12"
    elif failure_mode == "tool-failure":
        options["code"] = 1
    elif failure_mode == "timeout":
        options["failure"] = subprocess.TimeoutExpired("uv", 10)
    else:
        options["mutate"] = lambda r, _p: (r / "uv.lock").write_bytes(LOCK + b"\n")
    calls = fake_export(monkeypatch, **options)
    output = tmp_path / "output"
    assert sbom.export(root, output) == 2
    assert not (output / "coverage.json").exists()
    failure = json.loads((output / "failure.json").read_bytes())
    assert failure["status"] == "incomplete"
    if failure_mode == "old-tool":
        assert len(calls) == 1


@pytest.mark.parametrize("field", ["status", "components_including_root", "limitations"])
def test_read_only_verification_rejects_changed_coverage(monkeypatch, root, tmp_path, field):
    fake_export(monkeypatch)
    output = tmp_path / "output"
    assert sbom.export(root, output) == 0
    path = output / "coverage.json"
    value = json.loads(path.read_bytes())
    value[field] = True
    path.write_bytes(encode(value))
    before = path.read_bytes()
    assert not sbom.verify(root, output)
    assert path.read_bytes() == before


def test_verification_rejects_observed_input_change(monkeypatch, root, tmp_path):
    fake_export(monkeypatch)
    output = tmp_path / "output"
    assert sbom.export(root, output) == 0
    original = sbom.reconcile

    def change(*args):
        result = original(*args)
        (output / "lock-sbom.cdx.json").write_bytes(args[2] + b"\n")
        return result

    monkeypatch.setattr(sbom, "reconcile", change)
    with pytest.raises(ValueError, match="changed"):
        sbom.verify(root, output)


def test_private_lock_stops_before_tool_invocation(monkeypatch, root, tmp_path):
    (root / "uv.lock").write_bytes(
        LOCK.replace(b"https://pypi.org/simple", b"https://private.invalid")
    )
    monkeypatch.setattr(sbom.subprocess, "run", lambda *a, **k: pytest.fail("tool invoked"))
    assert sbom.export(root, tmp_path / "output") == 2


def test_explicit_versions_preserve_distinct_conditional_packages():
    lock = LOCK + (
        b'\n[[package]]\nname="beta"\nversion="3.0"\nsource={registry="https://pypi.org/simple"}\n'
    )
    value = fixture()
    value["components"].append(
        {
            "type": "library",
            "name": "beta",
            "version": "3.0",
            "bom-ref": "b3",
            "purl": "pkg:pypi/beta@3.0",
            "properties": [{"name": "uv:package:marker", "value": "python_version >= '3.14'"}],
        }
    )
    value["dependencies"].append({"ref": "b3"})
    result = sbom.reconcile(PROJECT, lock, encode(value))
    assert result["components_including_root"] == 4
    assert result["dependency_edges"] == 2


def test_metadata_variation_does_not_change_the_declared_graph():
    value = fixture()
    first = sbom.reconcile(PROJECT, LOCK, encode(value))
    value["metadata"]["timestamp"] = "2026-11-20T00:00:00Z"
    value["serialNumber"] = "urn:uuid:00000000-0000-4000-8000-000000000002"
    second = sbom.reconcile(PROJECT, LOCK, encode(value))
    assert (
        first["hashes"]["canonical_lock_projection"]
        == second["hashes"]["canonical_lock_projection"]
    )
    assert first["hashes"]["lock-sbom.cdx.json"] != second["hashes"]["lock-sbom.cdx.json"]


def test_inventory_workflow_preserves_failure_evidence_and_separates_schema_check():
    workflow = (ROOT / ".github/workflows/supply-chain-inventory.yml").read_text(encoding="utf-8")
    for required in (
        "contents: read",
        "persist-credentials: false",
        'version: "0.12.3"',
        "--verify",
        "check_sbom_reference.py",
        "if: always()",
        "schema-check.json",
    ):
        assert required in workflow
    assert "continue-on-error" not in workflow
    assert "pull_request_target" not in workflow
