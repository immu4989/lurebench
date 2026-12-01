"""Offline contracts for the narrow installed-wheel portability checks."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
PACKAGE = "lurebench"


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke = load_script("check_installed_portable")
driver = load_script("run_portable_check")


def test_strict_json_probe_detects_permissive_decoder():
    with pytest.raises(ValueError, match="accepted an invalid"):
        smoke.check_json(json.loads)


def test_json_probe_detects_changed_valid_values():
    with pytest.raises(ValueError, match="changed Unicode"):
        smoke.check_json(lambda raw: {})


def test_rejection_probe_rejects_silent_success():
    with pytest.raises(ValueError, match="accepted"):
        smoke.require_rejection(lambda: None)


@pytest.mark.parametrize("event", [
    "socket.connect", "socket.__new__", "socket.getaddrinfo", "subprocess.Popen",
    "os.system", "os.exec", "os.spawn", "os.posix_spawn",
])
def test_probe_forbids_external_execution(event):
    with pytest.raises(RuntimeError, match="external work"):
        smoke._forbid_external_work(event, ())


def test_probe_allows_local_filesystem_events():
    smoke._forbid_external_work("open", ("synthetic", "rb", 0))


def test_origin_rejects_escaped_import(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "synthetic_portable", SimpleNamespace(__file__=__file__))
    with pytest.raises(ValueError, match="escaped"):
        smoke._origin_check("synthetic_portable", tmp_path)


def test_origin_rejects_absent_import(tmp_path):
    with pytest.raises(ValueError, match="did not import"):
        smoke._origin_check("synthetic_missing_portable", tmp_path)


def test_script_requires_isolation(tmp_path):
    installed = tmp_path / "installed"
    installed.mkdir()
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_installed_portable.py"),
         "--package", PACKAGE, "--installed-root", str(installed)],
        cwd=tmp_path, capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr.strip() == "portable check failed: ValueError"


def test_script_rejects_source_root_even_when_isolated(tmp_path):
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(ROOT / "scripts/check_installed_portable.py"),
         "--package", PACKAGE, "--installed-root", str(ROOT)],
        cwd=tmp_path, capture_output=True, text=True, timeout=10, check=False,
    )
    assert result.returncode == 1
    assert result.stdout == ""


@pytest.fixture
def wheel_directory(tmp_path):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    (wheels / (PACKAGE + "-0.0.0-py3-none-any.whl")).write_bytes(b"synthetic-not-executed")
    return wheels


@pytest.mark.parametrize("install_code,probe_code", [(0, 0), (1, 0), (0, 1)])
def test_driver_preserves_failures_and_isolates_child(
    monkeypatch, tmp_path, wheel_directory, install_code, probe_code,
):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(
            returncode=(0, install_code, probe_code)[len(calls) - 1],
            stdout=b'{"synthetic":true}\n', stderr=b"synthetic diagnostic\n",
        )

    monkeypatch.setattr(driver.subprocess, "run", run)
    monkeypatch.setenv("PYTHONPATH", "must-not-be-inherited")
    output = tmp_path / "output with spaces"
    assert driver.run(PACKAGE, wheel_directory, output) == int(bool(install_code or probe_code))
    assert "check_wheel_integrity.py" in calls[0][0][3]
    assert calls[0][0][1:3] == ["-I", "-S"]
    assert "PYTHONPATH" not in calls[0][1]["env"]
    assert (output / "wheel-integrity.json").read_bytes() == b'{"synthetic":true}\n'
    assert "--no-index" in calls[1][0] and "--no-deps" in calls[1][0]
    assert calls[0][1]["cwd"] == output
    assert (output / "install.stderr.txt").read_bytes() == b"synthetic diagnostic\n"
    if install_code:
        assert len(calls) == 2
        assert not (output / "report.json").exists()
    else:
        assert len(calls) == 3
        assert calls[2][0][1:3] == ["-I", "-S"]
        assert "PYTHONPATH" not in calls[2][1]["env"]
        assert calls[2][1]["cwd"] == output
        assert (output / "report.json").read_bytes() == b'{"synthetic":true}\n'


def test_driver_refuses_existing_output(monkeypatch, tmp_path, wheel_directory):
    output = tmp_path / "existing"
    output.mkdir()
    monkeypatch.setattr(driver.subprocess, "run", lambda *a, **k: pytest.fail("unexpected install"))
    with pytest.raises(FileExistsError):
        driver.run(PACKAGE, wheel_directory, output)


def test_driver_never_installs_after_failed_integrity(monkeypatch, tmp_path, wheel_directory):
    calls = []

    def reject(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=1, stdout=b"", stderr=b"integrity failed\n")

    monkeypatch.setattr(driver.subprocess, "run", reject)
    output = tmp_path / "failed-integrity"
    assert driver.run(PACKAGE, wheel_directory, output) == 1
    assert len(calls) == 1
    assert (output / "wheel-integrity.stderr.txt").read_bytes() == b"integrity failed\n"
    assert not (output / "installed").exists()
    assert not (output / "install.stdout.txt").exists()


@pytest.mark.parametrize("kind", ["empty", "extra", "wrong-package"])
def test_driver_refuses_ambiguous_wheel_selection(tmp_path, wheel_directory, kind):
    wheel = next(wheel_directory.iterdir())
    if kind == "empty":
        wheel.unlink()
    elif kind == "extra":
        (wheel_directory / "other-0.0.0-py3-none-any.whl").write_bytes(b"synthetic")
    else:
        wheel.rename(wheel_directory / "other-0.0.0-py3-none-any.whl")
    with pytest.raises(ValueError, match="exactly the requested"):
        driver.run(PACKAGE, wheel_directory, tmp_path / "output")
    assert not (tmp_path / "output").exists()


def test_portability_workflow_has_explicit_narrow_matrix():
    workflow = (ROOT / ".github/workflows/portable-core.yml").read_text(encoding="utf-8")
    for expected in ("ubuntu-24.04", "macos-15", "windows-2025", '"3.11"', '"3.12"', '"3.13"'):
        assert expected in workflow
    assert "persist-credentials: false" in workflow
    assert "contents: read" in workflow
    assert "run_portable_check.py" in workflow
    assert "if: always()" in workflow
    assert "continue-on-error" not in workflow
