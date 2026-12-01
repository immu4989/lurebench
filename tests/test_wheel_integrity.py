"""Synthetic wheel corruption tests; no wheel is installed or imported."""

from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import stat
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "wheel_integrity", ROOT / "scripts/check_wheel_integrity.py"
)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


@pytest.fixture(params=["lurebench", "lurescope"])
def sample(tmp_path, request):
    package = request.param
    root = tmp_path / "source"
    (root / package).mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{package}"\nversion = "1.2.3"\nrequires-python = ">=3.11"\n'
        f'[project.scripts]\n{package} = "{package}.cli:main"\n',
        encoding="utf-8",
    )
    (root / package / "__init__.py").write_bytes(b"# must never execute\n")
    info = f"{package}-1.2.3.dist-info/"
    members = {
        package + "/__init__.py": b"# must never execute\n",
        info + "METADATA": (
            f"Metadata-Version: 2.4\nName: {package}\nVersion: 1.2.3\n"
            "Requires-Python: >=3.11\n\n"
        ).encode(),
        info + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        info + "entry_points.txt": f"[console_scripts]\n{package} = {package}.cli:main\n".encode(),
    }
    return package, root, members, tmp_path / f"{package}-1.2.3-py3-none-any.whl"


def build(sample, *, mutate_rows=None, extra=None):
    package, root, members, wheel = sample
    record = f"{package}-1.2.3.dist-info/RECORD"
    rows = [
        [
            name,
            "sha256="
            + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode(),
            str(len(raw)),
        ]
        for name, raw in members.items()
    ]
    rows.append([record, "", ""])
    if mutate_rows:
        mutate_rows(rows)
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    with ZipFile(wheel, "w", compression=ZIP_DEFLATED) as archive:
        for name, raw in members.items():
            archive.writestr(name, raw)
        archive.writestr(record, stream.getvalue().encode())
        if extra:
            archive.writestr(*extra)
    return wheel


def verify(sample, **kwargs):
    return check.verify(build(sample, **kwargs), sample[1], sample[0])


def test_valid_profile_and_snapshot_digest(sample):
    report = verify(sample)
    assert report["members"] == 5
    assert report["authenticated"] is False
    assert report["wheel_sha256"] == hashlib.sha256(sample[3].read_bytes()).hexdigest()


@pytest.mark.parametrize(
    "mutation",
    [
        lambda rows: rows.pop(0),
        lambda rows: rows.append(rows[0]),
        lambda rows: rows[0].__setitem__(1, "sha256=" + "A" * 43),
        lambda rows: rows[0].__setitem__(1, ""),
        lambda rows: rows[0].__setitem__(1, "sha1=abc"),
        lambda rows: rows[0].__setitem__(2, "01"),
        lambda rows: rows[-1].__setitem__(1, "sha256=self"),
        lambda rows: rows.append(["absent.txt", "sha256=abc", "3"]),
        lambda rows: rows[0].append("fourth"),
    ],
)
def test_record_rejects_incomplete_corrupt_or_ambiguous_inventory(sample, mutation):
    with pytest.raises(ValueError, match="RECORD"):
        verify(sample, mutate_rows=mutation)


@pytest.mark.parametrize(
    "path",
    [
        "../escape",
        "/absolute",
        "elsewhere.py",
        "startup.pth",
        "OTHER-1.2.3.dist-info/METADATA",
        "{p}/../escape",
        "{p}/a\\b",
        "{p}/a:stream",
        "{p}/x/CON.txt",
        "{p}/x./data",
        "{p}/.env",
        "{p}/__pycache__/a.pyc",
        "{p}/module.so",
        "{p}/x\nline",
        "{p}/new.py",
        "{p}-1.2.3.data/purelib/elsewhere.py",
        "{p}-1.2.3.dist-info/RECORD.jws",
    ],
)
def test_unexpected_installation_paths_are_rejected(sample, path):
    sample[2][path.format(p=sample[0])] = b"synthetic"
    with pytest.raises(ValueError):
        verify(sample)


@pytest.mark.parametrize(
    "file,old,new",
    [
        ("METADATA", b"Version: 1.2.3", b"Version: 1.2.4"),
        ("METADATA", b"Requires-Python: >=3.11", b"Requires-Python: >=3.12"),
        ("METADATA", b"Version: 1.2.3", b"Version: 1.2.3\nVersion: 1.2.3"),
        ("WHEEL", b"Wheel-Version: 1.0", b"Wheel-Version: 2.0"),
        ("WHEEL", b"Root-Is-Purelib: true", b"Root-Is-Purelib: false"),
        ("WHEEL", b"Tag: py3-none-any", b"Tag: cp312-cp312-linux_x86_64"),
        ("WHEEL", b"Tag: py3-none-any", b"Tag: py3-none-any\nTag: py3-none-any"),
        ("entry_points.txt", b".cli:main", b".unexpected:execute"),
    ],
)
def test_recomputed_hash_does_not_hide_metadata_changes(sample, file, old, new):
    name = f"{sample[0]}-1.2.3.dist-info/{file}"
    sample[2][name] = sample[2][name].replace(old, new)
    with pytest.raises(ValueError):
        verify(sample)


def test_duplicate_archive_members_rejected(sample):
    with pytest.warns(UserWarning, match="Duplicate"):
        wheel = build(sample, extra=next(iter(sample[2].items())))
    with pytest.raises(ValueError, match="duplicate"):
        check.verify(wheel, sample[1], sample[0])


def test_case_colliding_paths_rejected(sample):
    package = sample[0]
    sample[2][package + "/Data.txt"] = b"one"
    sample[2][package + "/data.txt"] = b"two"
    with pytest.raises(ValueError, match="case-colliding"):
        verify(sample)


def test_file_and_parent_directory_collision_rejected(sample):
    sample[2][sample[0] + "/folder"] = b"file"
    sample[2][sample[0] + "/folder/data.txt"] = b"data"
    with pytest.raises(ValueError, match="parent directory"):
        verify(sample)


@pytest.mark.parametrize("sample", ["lurescope"], indirect=True)
@pytest.mark.parametrize("damage", ["startup-hook", "bad-record"])
def test_source_only_gate_does_not_replace_integrity_gate(sample, damage):
    (sample[1] / "spec").mkdir()
    (sample[1] / "spec/decision-policy-v3.schema.json").write_bytes(b"{}")
    destination = "lurescope-1.2.3.data/data/share/lurescope/spec/decision-policy-v3.schema.json"
    sample[2][destination] = b"{}"
    spec = importlib.util.spec_from_file_location(
        "old_source_gate", ROOT / "scripts/check_mandate_wheel.py"
    )
    source_gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(source_gate)
    if damage == "startup-hook":
        sample[2]["unexpected.pth"] = b"# synthetic startup hook"
        wheel = build(sample)
    else:
        wheel = build(sample, mutate_rows=lambda rows: rows[0].__setitem__(1, "sha256=wrong"))
    assert source_gate.verify(wheel, sample[1], sample[0]) >= 1
    with pytest.raises(ValueError):
        check.verify(wheel, sample[1], sample[0])


def test_symlink_member_rejected(sample):
    info = ZipInfo(sample[0] + "/linked.txt")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ValueError, match="member type"):
        verify(sample, extra=(info, b"/synthetic/target"))


def test_stale_code_rejected_even_with_valid_record(sample):
    sample[2][sample[0] + "/__init__.py"] = b"# changed code"
    with pytest.raises(ValueError, match="differs from checkout"):
        verify(sample)


@pytest.mark.parametrize(
    "limit", ["MAX_ARCHIVE_BYTES", "MAX_MEMBER_BYTES", "MAX_TOTAL_BYTES", "MAX_MEMBERS"]
)
def test_work_limits_reject_before_success(sample, monkeypatch, limit):
    monkeypatch.setattr(check, limit, 1)
    with pytest.raises(ValueError):
        verify(sample)


def test_filename_version_is_bound(sample):
    wheel = build(sample)
    changed = wheel.with_name(wheel.name.replace("1.2.3", "1.2.4"))
    wheel.rename(changed)
    with pytest.raises(ValueError, match="filename"):
        check.verify(changed, sample[1], sample[0])


def test_scope_data_location_is_allowed(sample):
    if sample[0] == "lurescope":
        sample[2]["lurescope-1.2.3.data/data/share/lurescope/spec/example.json"] = b"{}"
        assert verify(sample)["members"] == 6
    else:
        sample[2]["lurebench-1.2.3.data/data/share/lurebench/spec/example.json"] = b"{}"
        with pytest.raises(ValueError, match="installation path"):
            verify(sample)


def test_cli_emits_machine_readable_report_and_no_writes(sample, capsys):
    wheel = build(sample)
    before = {p: p.read_bytes() for p in sample[1].parent.rglob("*") if p.is_file()}
    assert check.main([str(wheel), "--package", sample[0], "--root", str(sample[1])]) == 0
    assert json.loads(capsys.readouterr().out)["authenticated"] is False
    assert before == {p: p.read_bytes() for p in sample[1].parent.rglob("*") if p.is_file()}


def test_cli_corrupt_archive_is_redacted(sample, capsys):
    sample[3].write_bytes(b"private-malformed-zip")
    with pytest.raises(SystemExit) as error:
        check.main([str(sample[3]), "--package", sample[0], "--root", str(sample[1])])
    assert error.value.code == 1
    output = capsys.readouterr()
    assert not output.out and "private-malformed" not in output.err


def test_release_and_ci_run_integrity_before_install_or_authority():
    for name in ("ci.yml", "release.yml"):
        path = ROOT / ".github/workflows" / name
        if not path.exists():
            pytest.skip("workflow not included by this source archive")
        workflow = path.read_text(encoding="utf-8")
        assert "scripts/check_wheel_integrity.py" in workflow
        assert workflow.index("scripts/check_wheel_integrity.py") < workflow.index(
            "scripts/check_mandate_wheel.py"
        )
