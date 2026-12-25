"""Offline CLI contract for a synthetic wheel and a hand-written installation."""

import base64
import hashlib
import json
import runpy
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_installed_wheel.py"
INFO = "lurescope-1.2.3.dist-info"
DATA = "lurescope-1.2.3.data/data/"
FLAGS = ("--wheel", "--expected-sha256", "--package", "--root", "--site-packages", "--data-root")


def installation(tmp_path, *, data_root=None):
    root = tmp_path / "private-checkout"
    target = tmp_path / "private-target"
    wheel = tmp_path / "private-archives/lurescope-1.2.3-py3-none-any.whl"
    (root / "lurescope").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname = "lurescope"\nversion = "1.2.3"\nrequires-python = ">=3.11"\n'
        '[project.scripts]\nlurescope = "lurescope.main:main"\n',
        encoding="utf-8",
    )
    members = {
        "lurescope/__init__.py": b"from .main import main\n",
        "lurescope/main.py": (
            f"from pathlib import Path\nPath({str(tmp_path / 'executed')!r}).touch()\n"
            "def main(): return 0  # private-0\n"
        ).encode(),
        f"{INFO}/METADATA": (
            b"Metadata-Version: 2.4\nName: lurescope\nVersion: 1.2.3\nRequires-Python: >=3.11\n\n"
        ),
        f"{INFO}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{INFO}/entry_points.txt": b"[console_scripts]\nlurescope = lurescope.main:main\n",
    }
    if data_root is not None:
        members[DATA + "share/lurescope/spec/example.json"] = b"{}"

    rows = []
    for name, raw in members.items():
        if name.endswith(".py"):
            (root / name).write_bytes(raw)
        dest = data_root / name.removeprefix(DATA) if name.startswith(DATA) else target / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
        rows.append(f"{name},sha256={digest},{len(raw)}\n")

    record = f"{INFO}/RECORD"
    wheel.parent.mkdir()
    with ZipFile(wheel, "w") as archive:
        for name, raw in members.items():
            archive.writestr(name, raw)
        archive.writestr(record, "".join(rows) + f"{record},,\n")
    (target / record).write_bytes(b"installer-rewritten\n")

    options = {
        "--wheel": str(wheel),
        "--expected-sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "--package": "lurescope",
        "--root": str(root),
        "--site-packages": str(target),
    }
    if data_root is not None:
        options["--data-root"] = str(data_root)
    return options


def argv(options):
    return [arg for pair in options.items() for arg in pair]


def snapshot(root):
    return {
        p: (p.lstat().st_mtime_ns, p.read_bytes() if p.is_file() else None) for p in root.rglob("*")
    }


def check_output(code, out, err, status=None):
    output = out + err
    assert len(output) <= 1024
    details = ("private-", "main.py", "entry_points.txt", "Traceback", "ValueError", "BadZipFile")
    for detail in details:
        assert detail not in output
    if status is None:
        assert code == 2
        assert not out and err
        return
    assert code == (0 if status == "match" else 1)
    assert not err
    report = json.loads(out)
    assert report["schema"] == "lure-installed-wheel-v1"
    assert report["package"] == "lurescope"
    assert report["authenticated"] is False
    assert report["status"] == status
    assert report["matches"] is (status == "match")
    return report["counts"]


def isolated(tmp_path, options, status=None):
    before = snapshot(tmp_path)
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *argv(options)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert not (tmp_path / "executed").exists()
    assert snapshot(tmp_path) == before
    module = Path(options["--site-packages"]) / "lurescope/main.py"
    digest = hashlib.sha256(module.read_bytes())
    output = result.stdout + result.stderr
    assert digest.hexdigest() not in output
    assert base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode() not in output
    return check_output(result.returncode, result.stdout, result.stderr, status)


def test_isolated_match_then_same_size_drift_without_execution_or_writes(tmp_path):
    options = installation(tmp_path)
    assert isolated(tmp_path, options, "match") == {
        "matched": 5,
        "missing": 0,
        "changed": 0,
        "unexpected": 0,
    }
    module = Path(options["--site-packages"]) / "lurescope/main.py"
    module.write_bytes(module.read_bytes().replace(b"private-0", b"private-1"))
    assert isolated(tmp_path, options, "drift") == {
        "matched": 4,
        "missing": 0,
        "changed": 1,
        "unexpected": 0,
    }


def test_missing_and_unexpected_files_are_counted_without_names(tmp_path):
    options = installation(tmp_path)
    info = Path(options["--site-packages"]) / INFO
    (info / "entry_points.txt").rename(info / "private-backup.txt")
    assert isolated(tmp_path, options, "drift") == {
        "matched": 4,
        "missing": 1,
        "changed": 0,
        "unexpected": 1,
    }


def test_isolated_wrong_pin_precedes_archive_decoding(tmp_path):
    options = installation(tmp_path)
    isolated(tmp_path, {**options, "--expected-sha256": "0" * 64}, "wheel_pin_mismatch")
    wheel = Path(options["--wheel"])
    wheel.write_bytes(b"private-not-a-zip")
    assert isolated(tmp_path, options, "wheel_pin_mismatch") == {
        "matched": 0,
        "missing": 0,
        "changed": 0,
        "unexpected": 0,
    }
    options["--expected-sha256"] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    isolated(tmp_path, options)


@pytest.fixture
def cli(capsys):
    main = runpy.run_path(str(SCRIPT))["main"]

    def invoke(options, *extra, status=None):
        code = main([*argv(options), *extra])
        out, err = capsys.readouterr()
        return check_output(code, out, err, status)

    return invoke


@pytest.mark.parametrize("prefix", ["private-prefix", "private-target"])
def test_shared_data_under_install_prefix_or_uv_target(tmp_path, cli, prefix):
    data_root = tmp_path / prefix
    options = installation(tmp_path, data_root=data_root)
    assert cli(options, status="match")["matched"] == 6
    (data_root / "share/lurescope/spec/example.json").write_bytes(b"[]")
    assert cli(options, status="drift")["changed"] == 1


@pytest.mark.parametrize("flag", FLAGS)
def test_required_exactly_once_for_shared_data_wheel(tmp_path, cli, flag):
    options = installation(tmp_path, data_root=tmp_path / "private-prefix")
    cli(options, f"{flag}={options[flag]}")
    del options[flag]
    cli(options)


@pytest.mark.parametrize(
    "pin",
    ["A" * 64, "g" * 64, "a" * 63, "a" * 65, pytest.param("private-" + "x" * 8192, id="long")],
)
def test_malformed_pin_is_not_drift(tmp_path, cli, pin):
    options = installation(tmp_path)
    options["--expected-sha256"] = pin
    cli(options)


def test_invalid_package_does_not_echo_parser_input(tmp_path, cli):
    options = installation(tmp_path)
    options["--package"] = "private-package-" + "x" * 8192
    cli(options)


def test_source_mismatch_is_not_installation_drift(tmp_path, cli):
    options = installation(tmp_path)
    (Path(options["--root"]) / "lurescope/main.py").write_bytes(b"# private-source\n")
    cli(options)


def test_unsafe_layout_is_not_installation_drift(tmp_path, cli):
    options = installation(tmp_path)
    package = Path(options["--site-packages"]) / "lurescope"
    try:
        (package / "private-link").symlink_to(package / "main.py")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    cli(options)
