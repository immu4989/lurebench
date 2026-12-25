"""Exercise the profile export boundary with real staging and no uv process."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_dependency_profile.py"
SPEC = importlib.util.spec_from_file_location("check_dependency_profile", SCRIPT)
profile = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(profile)

PROJECT = b"""\
[project]
name = "example"
version = "1.0"
[project.optional-dependencies]
docs = ["renderer"]
plots = ["chart-lib"]
[dependency-groups]
dev = ["linter"]
"""
LOCK = b'[[package]]\nname = "example"\nversion = "1.0"\nsource = { editable = "." }\n'
PINS = b"chart-lib==3.0\r\nrenderer==4.2\r\n"
VERSION = b"uv 0.12.3\n"


@pytest.fixture
def uv(tmp_path, monkeypatch):
    # A relative path to this file would resolve, but must still be rejected.
    monkeypatch.chdir(tmp_path)
    exe = tmp_path / "uv"
    exe.touch(mode=0o700)
    (tmp_path / "uv.toml").write_bytes(b"offline = false\n")
    run = Mock()
    monkeypatch.setattr(subprocess, "run", run)
    yield exe, run

    # Check cleanup on successful returns and on every exception path.
    for call in run.call_args_list:
        assert not Path(call.kwargs["cwd"]).exists()
        if call.args[0][1] == "export":
            assert call.kwargs["stdout"].closed


@pytest.mark.parametrize(
    "extras, flags, version, pins",
    [
        ([], [], VERSION, b""),
        (
            ["docs", "plots"], ["--extra", "docs", "--extra", "plots"],
            b"uv 0.12.3 (build)\r\n", PINS,
        ),
    ],
)
def test_locked_offline_export_in_private_copy(uv, monkeypatch, extras, flags, version, pins):
    exe, run = uv
    monkeypatch.setenv("UV_PROJECT", str(exe.parent))
    monkeypatch.setenv("UV_CONFIG_FILE", str(exe.parent / "uv.toml"))
    monkeypatch.setenv("UV_OFFLINE", "0")
    monkeypatch.setenv("UV_PYTHON", "other-python")
    monkeypatch.setenv("VIRTUAL_ENV", "other-env")
    allowed = ("PATH", "SYSTEMROOT", "WINDIR")
    inherited = {key: os.environ[key] for key in allowed if key in os.environ}

    def inspect_call(command, *, cwd, env, stdin, stdout, stderr, check, timeout):
        stage = Path(cwd)
        assert stage.is_absolute() and stage != Path.cwd()
        assert stage == Path(run.call_args_list[0].kwargs["cwd"])
        assert not (stage / "uv.toml").exists()
        assert env == {**inherited, "TMPDIR": cwd, "TMP": cwd, "TEMP": cwd}
        assert stdin == stderr == subprocess.DEVNULL
        assert check is True
        if os.name == "posix":
            assert stage.stat().st_mode & 0o077 == 0
        for name, expected in (("pyproject.toml", PROJECT), ("uv.lock", LOCK)):
            path = stage / name
            assert not path.is_symlink() and path.read_bytes() == expected
            if os.name == "posix":
                assert path.stat().st_mode & 0o077 == 0

        if command[1] == "--version":
            assert {p.name for p in stage.iterdir()} == {"pyproject.toml", "uv.lock"}
            assert timeout == 10
            assert stdout == subprocess.PIPE
            return subprocess.CompletedProcess(command, 0, stdout=version)

        assert timeout == 60
        stdout.write(pins)
        return subprocess.CompletedProcess(command, 0)

    run.side_effect = inspect_call
    assert profile._export(PROJECT, LOCK, extras, exe) == pins
    assert [call.args[0] for call in run.call_args_list] == [
        [exe, "--version"],
        [
            exe, "export", "--offline", "--locked", "--no-default-groups",
            "--no-header", "--no-annotate", "--no-hashes", "--no-emit-project",
            "--no-python-downloads", "--no-config", "--no-cache",
            "--format", "requirements-txt", "--python", sys.executable, *flags,
        ],
    ]


def test_invalid_uv_paths_fail_before_launch(uv):
    exe, run = uv
    for path in (Path(exe.name), exe.with_name("missing"), exe.parent):
        with pytest.raises(ValueError, match="absolute uv path"):
            profile._export(PROJECT, LOCK, [], path)
    run.assert_not_called()


@pytest.mark.parametrize(
    "version",
    [b"other 0.12.3\n", b"uv 0.12.4\n", b"uv 0.12.30\n", b"uv 0.12.3\nextra\n"],
)
def test_unapproved_version_stops_before_export(uv, version):
    exe, run = uv
    run.return_value = subprocess.CompletedProcess([exe, "--version"], 0, stdout=version)
    with pytest.raises(ValueError, match="unexpected uv version"):
        profile._export(PROJECT, LOCK, [], exe)
    assert [call.args[0] for call in run.call_args_list] == [[exe, "--version"]]


@pytest.mark.parametrize("step, timeout", [("--version", 10), ("export", 60)])
@pytest.mark.parametrize(
    "error_type",
    [subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError],
    ids=["nonzero", "timeout", "missing-at-launch"],
)
def test_uv_failure_stops_immediately(uv, step, timeout, error_type):
    exe, run = uv

    def fail(command, **options):
        if command[1] != step:
            return subprocess.CompletedProcess(command, 0, stdout=VERSION)
        assert options["check"] is True
        assert options["timeout"] == timeout
        if error_type is subprocess.TimeoutExpired:
            raise subprocess.TimeoutExpired(command, timeout)
        if error_type is subprocess.CalledProcessError:
            raise subprocess.CalledProcessError(1, command)
        raise FileNotFoundError(exe)

    run.side_effect = fail
    with pytest.raises(error_type):
        profile._export(PROJECT, LOCK, [], exe)
    steps = [call.args[0][1] for call in run.call_args_list]
    assert steps == (["--version"] if step == "--version" else ["--version", "export"])


@pytest.mark.parametrize("filename", ["pyproject.toml", "uv.lock"])
def test_edited_staged_input_invalidates_successful_export(uv, filename):
    exe, run = uv

    def edit(command, *, cwd, stdout, **kwargs):
        if command[1] == "--version":
            return subprocess.CompletedProcess(command, 0, stdout=VERSION)
        stdout.write(PINS)
        path = Path(cwd) / filename
        assert path.parent != Path.cwd()
        path.write_bytes(path.read_bytes().replace(b"1.0", b"1.1"))
        return subprocess.CompletedProcess(command, 0)

    run.side_effect = edit
    with pytest.raises(ValueError, match="changed metadata"):
        profile._export(PROJECT, LOCK, ["docs", "plots"], exe)
