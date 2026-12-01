"""Offline contracts for hash-pinned build orchestration; build tools are mocked."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location("locked_build", ROOT / "scripts/build_locked.py")
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)
PIN = "hatchling==1.33.0 --hash=sha256:" + "a" * 64 + "\n"


@pytest.fixture
def source(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        '[project]\nname="lurebench"\nversion="1.2.3"\n'
        '[build-system]\nrequires=["hatchling"]\nbuild-backend="hatchling.build"\n',
    )
    (root / "build-requirements.in").write_text("hatchling==1.33.0\n")
    (root / "build-requirements.txt").write_text(PIN)
    return root


def fake_stages(monkeypatch, *, fail=None, inventory=None, mutate=None, frontend="uv 0.12.3"):
    calls = []
    if inventory is None:
        inventory = [{"name": "hatchling", "version": "1.33.0"}]

    def stage(command, work, name, *, env, cwd):
        calls.append((command, name, env, cwd))
        if name == fail:
            raise subprocess.TimeoutExpired(command, 300)
        if name == "frontend":
            (work / "frontend.stdout.txt").write_text(frontend + "\n")
        elif name == "inventory":
            (work / "inventory.stdout.txt").write_text(json.dumps(inventory))
        elif name == "build":
            out = work / "dist"
            out.mkdir()
            (out / "lurebench-1.2.3-py3-none-any.whl").write_bytes(b"synthetic wheel")
            (out / "lurebench-1.2.3.tar.gz").write_bytes(b"synthetic archive")
            if mutate:
                mutate(work)

    monkeypatch.setattr(driver, "_stage", stage)
    return calls


def run(source, tmp_path, **options):
    return driver.build(
        source, tmp_path / "work", tmp_path / "artifacts", uv="reviewed-uv", **options
    )


def record(tmp_path):
    return json.loads((tmp_path / "work/build-record.json").read_text())


def test_complete_inventory_gates_before_artifact_copy(source, tmp_path, monkeypatch):
    calls = fake_stages(monkeypatch)
    assert run(source, tmp_path) == 0
    assert record(tmp_path)["status"] == "complete"
    assert record(tmp_path)["installed_packages"] == {"hatchling": "1.33.0"}
    assert len(record(tmp_path)["artifacts"]) == 2
    install = next(c[0] for c in calls if c[1] == "install-tools")
    for argument in ("--require-hashes", "--only-binary", "--no-config", "--no-cache", "--strict"):
        assert argument in install
    assert "--no-deps" not in install  # An omitted transitive requirement must not be ignored.
    assert install[install.index("--only-binary") + 1] == ":all:"
    build = next(c[0] for c in calls if c[1] == "build")
    for argument in ("--offline", "--no-build-isolation", "--no-sources", "--no-config"):
        assert argument in build
    assert {c[1] for c in calls} >= {
        "check_source_distribution.py",
        "check_wheel_integrity.py",
        "check_mandate_wheel.py",
    }


@pytest.mark.parametrize(
    "stage",
    [
        "frontend",
        "create-environment",
        "install-tools",
        "inventory",
        "build",
        "check_source_distribution.py",
        "check_wheel_integrity.py",
        "check_mandate_wheel.py",
    ],
)
def test_every_stage_failure_is_incomplete_and_withholds_artifacts(
    source, tmp_path, monkeypatch, stage
):
    fake_stages(monkeypatch, fail=stage)
    assert run(source, tmp_path) == 1
    assert record(tmp_path)["status"] == "incomplete"
    assert record(tmp_path)["error_type"] == "TimeoutExpired"
    assert not (tmp_path / "artifacts").exists()


@pytest.mark.parametrize(
    "inventory",
    [
        [],
        [{"name": "hatchling", "version": "1.32.0"}],
        [{"name": "other", "version": "1.33.0"}],
        [{"name": "hatchling", "version": "1.33.0"}, {"name": "extra", "version": "1.0"}],
        [{"name": "hatchling", "version": 1}],
        {"hatchling": "1.33.0"},
    ],
)
def test_inventory_must_match_exactly_before_build(source, tmp_path, monkeypatch, inventory):
    calls = fake_stages(monkeypatch, inventory=inventory)
    assert run(source, tmp_path) == 1
    assert record(tmp_path)["stage"] == "inventory"
    assert not any(c[1] == "build" for c in calls)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "hatchling>=1\n",
        "hatchling==1.33.0\n",
        "hatchling @ https://example.invalid/tool.whl\n",
        "--extra-index-url https://example.invalid\n" + PIN,
        PIN + PIN,
        PIN.replace("sha256:", "sha1:"),
        PIN.replace("a" * 64, "a" * 63),
        PIN.replace("hatchling", "hatchling[extra]"),
        "hatchling==1.33.0 \\\n",
        PIN.replace("1.33.0", "1.*"),
    ],
)
def test_lock_rejects_unpinned_ambiguous_or_external_inputs(raw):
    with pytest.raises(ValueError):
        driver.pins(raw.encode())


def test_lock_accepts_reviewed_multiline_hashes():
    raw = (
        "# tool inventory\nhatchling==1.33.0 \\\n"
        "    --hash=sha256:" + "a" * 64 + " \\\n"
        "    --hash=sha256:" + "b" * 64 + "\n"
    )
    assert driver.pins(raw.encode()) == {"hatchling": "1.33.0"}


def test_changed_source_inputs_prevent_artifact_copy(source, tmp_path, monkeypatch):
    fake_stages(
        monkeypatch, mutate=lambda work: (source / "build-requirements.in").write_text("changed")
    )
    assert run(source, tmp_path) == 1
    assert record(tmp_path)["status"] == "incomplete"
    assert not (tmp_path / "artifacts").exists()


@pytest.mark.parametrize(
    "frontend", ["uv 0.11.12", "uv 0.12.30", "unrelated 0.12.3", "uv 0.12.3\nextra"]
)
def test_frontend_is_explicitly_pinned(source, tmp_path, monkeypatch, frontend):
    calls = fake_stages(monkeypatch, frontend=frontend)
    assert run(source, tmp_path) == 1
    assert len(calls) == 1


@pytest.mark.parametrize("target", ["work", "artifacts"])
def test_never_reuses_existing_output(source, tmp_path, monkeypatch, target):
    calls = fake_stages(monkeypatch)
    directory = tmp_path / target
    directory.mkdir()
    (directory / "keep").write_bytes(b"user owned")
    with pytest.raises(FileExistsError):
        run(source, tmp_path)
    assert not calls and (directory / "keep").read_bytes() == b"user owned"


def test_work_directory_cannot_pollute_checkout(source, tmp_path, monkeypatch):
    calls = fake_stages(monkeypatch)
    with pytest.raises(ValueError):
        driver.build(source, source / "work", tmp_path / "artifacts")
    assert not calls


def test_offline_wheelhouse_disables_index_resolution(source, tmp_path, monkeypatch):
    calls = fake_stages(monkeypatch)
    wheelhouse = tmp_path / "approved-wheels"
    wheelhouse.mkdir()
    assert run(source, tmp_path, wheelhouse=wheelhouse) == 0
    install = next(c[0] for c in calls if c[1] == "install-tools")
    assert "--no-index" in install and "--offline" in install
    assert "--default-index" not in install
    assert install[install.index("--find-links") + 1] == str(wheelhouse)


def test_environment_does_not_disable_hashes_or_reuse_python_path(monkeypatch):
    monkeypatch.setenv("UV_NO_VERIFY_HASHES", "1")
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "https://example.invalid")
    monkeypatch.setenv("PYTHONPATH", "/synthetic")
    monkeypatch.setenv("VIRTUAL_ENV", "/synthetic")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1234567890")
    environment = driver.environment()
    for name in ("UV_NO_VERIFY_HASHES", "PIP_EXTRA_INDEX_URL", "PYTHONPATH", "VIRTUAL_ENV"):
        assert name not in environment
    assert environment["SOURCE_DATE_EPOCH"] == "1234567890"


def test_stage_writes_logs_and_has_timeout(tmp_path, monkeypatch):
    def fake(command, **kwargs):
        assert kwargs["timeout"] == driver.STAGE_TIMEOUT
        assert kwargs["check"] is False
        kwargs["stdout"].write(b"output")
        kwargs["stderr"].write(b"diagnostic")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(driver.subprocess, "run", fake)
    driver._stage(["synthetic"], tmp_path, "example", env={}, cwd=tmp_path)
    assert (tmp_path / "example.stdout.txt").read_bytes() == b"output"
    assert (tmp_path / "example.stderr.txt").read_bytes() == b"diagnostic"


def test_repository_lock_and_build_declaration_agree():
    expected = driver.pins((ROOT / "build-requirements.txt").read_bytes())
    requested = [
        line
        for line in (ROOT / "build-requirements.in").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    assert len(requested) == 1
    name, version = requested[0].split("==")
    assert expected[name] == version


def test_ci_release_and_portable_use_locked_build():
    for filename in ("ci.yml", "release.yml", "portable-core.yml"):
        workflow = (ROOT / ".github/workflows" / filename).read_text()
        assert "scripts/build_locked.py" in workflow


@pytest.mark.parametrize(
    "raw",
    [
        'project = "not a table"\n',
        '[project]\nname = []\nversion = "1.2.3"\n[build-system]\n',
        '[project]\nname = "lurebench"\nversion = true\n[build-system]\n',
        '[project]\nname = "lurebench"\nversion = "../bad"\n[build-system]\n',
    ],
)
def test_malformed_identity_fails_before_tool_execution(source, tmp_path, monkeypatch, raw):
    calls = fake_stages(monkeypatch)
    (source / "pyproject.toml").write_text(raw)
    with pytest.raises(ValueError):
        run(source, tmp_path)
    assert not calls and not (tmp_path / "work").exists()


@pytest.mark.parametrize(
    "requirement",
    [
        "hatchling>=99",
        "hatchling==1.32.0",
        "other",
        "hatchling @ https://example.invalid/backend.whl",
        "hatchling[plugin]",
    ],
)
def test_backend_requirement_must_match_locked_profile(source, tmp_path, monkeypatch, requirement):
    calls = fake_stages(monkeypatch)
    path = source / "pyproject.toml"
    path.write_text(
        path.read_text().replace('requires=["hatchling"]', f'requires=["{requirement}"]')
    )
    with pytest.raises(ValueError):
        run(source, tmp_path)
    assert not calls


@pytest.mark.parametrize("requirement", ["hatchling>=1.33", "hatchling==1.33.0.0"])
def test_numeric_backend_requirement_is_satisfied(source, tmp_path, monkeypatch, requirement):
    fake_stages(monkeypatch)
    path = source / "pyproject.toml"
    path.write_text(
        path.read_text().replace('requires=["hatchling"]', f'requires=["{requirement}"]')
    )
    assert run(source, tmp_path) == 0
