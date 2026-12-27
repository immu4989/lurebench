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
    extras = ""
    if package == "lurebench":
        extras = "".join(
            f"Provides-Extra: {extra}\n"
            f"Requires-Dist: torch>=2.0; extra == '{extra}'\n"
            f"Requires-Dist: transformers>=5.25.0; extra == '{extra}'\n"
            for extra in ("all", "binoculars", "llamaguard", "llamaguard-cpu")
        )
        extras += "Requires-Dist: accelerate>=0.26; extra == 'llamaguard'\n"
        extras += "Requires-Dist: accelerate>=0.26; extra == 'all'\n"
    members = {
        package + "/__init__.py": b"# must never execute\n",
        info + "METADATA": (
            f"Metadata-Version: 2.4\nName: {package}\nVersion: 1.2.3\n"
            f"Requires-Python: >=3.11\n{extras}\n"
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


@pytest.mark.parametrize("sample", ["lurebench"], indirect=True)
@pytest.mark.parametrize(
    "old,new",
    [
        (b"Provides-Extra: all\n", b""),
        (b"Provides-Extra: llamaguard-cpu\n", b""),
        (b"Requires-Dist: transformers>=5.25.0; extra == 'llamaguard'\n", b""),
        (b"Requires-Dist: transformers>=5.25.0; extra == 'llamaguard-cpu'\n", b""),
        (b"5.25.0; extra == 'llamaguard-cpu'", b"5.19.0; extra == 'llamaguard-cpu'"),
        (b">=5.25.0; extra == 'binoculars'", b">=4.38; extra == 'binoculars'"),
        (b"5.25.0; extra == 'all'", b"5.25.0; extra == 'dev'"),
        (b"5.25.0; extra == 'all'", b"5.25.0; extra == 'all' or extra == ''"),
        (b"\n\n", b"\nRequires-Dist: Transformers>=5.25.0\n\n"),
    ],
)
def test_transformers_wheel_extras_required_even_with_valid_record(sample, old, new):
    name = "lurebench-1.2.3.dist-info/METADATA"
    sample[2][name] = sample[2][name].replace(old, new)
    with pytest.raises(ValueError, match="transformers"):
        verify(sample)


@pytest.mark.parametrize("sample", ["lurebench"], indirect=True)
@pytest.mark.parametrize(
    "replacement",
    [
        b"",
        b"Requires-Dist: torch>=1.9; extra == 'llamaguard-cpu'\n",
        b"Requires-Dist: torch>=2.0; extra == 'llamaguard'\n",
    ],
)
def test_llamaguard_cpu_requires_torch_with_floor(sample, replacement):
    name = "lurebench-1.2.3.dist-info/METADATA"
    sample[2][name] = sample[2][name].replace(
        b"Requires-Dist: torch>=2.0; extra == 'llamaguard-cpu'\n", replacement
    )
    with pytest.raises(ValueError, match="torch"):
        verify(sample)


@pytest.mark.parametrize("sample", ["lurebench"], indirect=True)
@pytest.mark.parametrize(
    "requirement",
    [
        b"torch>=2.0; extra == 'llamaguard-cpu'",
        b"Accelerate>=0.26; extra == 'llamaguard-cpu'",
        b"accelerate; extra == 'llamaguard' or extra == 'llamaguard-cpu'",
        b"other; extra == 'llamaguard-cpu'",
        b"torch>=2.0",
        b"accelerate>=0.26",
        b"other; python_version >= '3.11'",
    ],
)
def test_wheel_rejects_additional_cpu_or_core_dependency(sample, requirement):
    name = "lurebench-1.2.3.dist-info/METADATA"
    sample[2][name] = sample[2][name].replace(b"\n\n", b"\nRequires-Dist: " + requirement + b"\n\n")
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


@pytest.fixture(scope="module")
def check_installation():
    spec = importlib.util.spec_from_file_location(
        "installed_wheel", ROOT / "scripts/check_installed_wheel.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check_installation


@pytest.fixture
def installed(sample, tmp_path, request):
    """Stage only synthetic bytes; never install or import the sample."""
    package, root, members, wheel = sample
    site = tmp_path / "site-packages"
    for name, payload in members.items():
        path = site / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    info = site / f"{package}-1.2.3.dist-info"
    (info / "RECORD").write_bytes(b"rewritten by installer\n")

    options = {"site_packages": site}
    layout = getattr(request, "param", None)
    if layout:
        assert package == "lurescope"
        prefix = site if layout == "target" else tmp_path / "prefix"
        options["data_root"] = prefix
        for name, payload in (("spec/example.json", b"{}"), ("notice.txt", b"notice")):
            members[f"lurescope-1.2.3.data/data/share/lurescope/{name}"] = payload
            path = prefix / "share/lurescope" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)

    build(sample)
    return {
        "wheel": wheel,
        "root": root,
        "package": package,
        "expected_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        **options,
    }


def assert_installation(report, package, status, *, matched, changed=0, missing=0, unexpected=0):
    assert report["schema"] == "lure-installed-wheel-v1"
    assert report["package"] == package
    assert report["status"] == status
    assert report["matches"] is (status == "match")
    assert report["authenticated"] is False
    counts = report["counts"]
    assert counts["matched"] == matched
    assert counts["changed"] == changed
    assert counts["missing"] == missing
    assert counts["unexpected"] == unexpected


def test_installed_match_counts_only_verified_payloads(installed, check_installation):
    site, package = installed["site_packages"], installed["package"]
    info = site / f"{package}-1.2.3.dist-info"
    for name in ("INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json"):
        (info / name).write_bytes(b"installer state")
    (site / "unrelated.py").touch()
    (site / f"{package}-0.0.1.dist-info").mkdir()
    before = {p: p.read_bytes() for p in site.rglob("*") if p.is_file()}
    assert_installation(check_installation(**installed), package, "match", matched=4)
    assert before == {p: p.read_bytes() for p in site.rglob("*") if p.is_file()}


@pytest.mark.parametrize("name", ["__init__.py", "METADATA", "WHEEL", "entry_points.txt"])
def test_installed_same_size_corruption(installed, check_installation, name):
    site, package = installed["site_packages"], installed["package"]
    parent = package if name == "__init__.py" else f"{package}-1.2.3.dist-info"
    path = site / parent / name
    path.write_bytes(b"!" * path.stat().st_size)
    report = check_installation(**installed)
    assert_installation(report, package, "drift", matched=3, changed=1)
    output = json.dumps(report)
    digest = hashlib.sha256(path.read_bytes())
    assert str(site) not in output
    assert digest.hexdigest() not in output
    assert base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode() not in output


def test_installed_missing_package_tree(installed, check_installation, tmp_path):
    package = installed["package"]
    (installed["site_packages"] / package).rename(tmp_path / "removed")
    assert_installation(check_installation(**installed), package, "drift", matched=3, missing=1)


def test_installed_record_is_required_but_cannot_approve_extras(installed, check_installation):
    site, package = installed["site_packages"], installed["package"]
    record = site / f"{package}-1.2.3.dist-info/RECORD"
    (site / package / "extra.py").touch()
    record.write_text(f"{package}/extra.py,,\n", encoding="utf-8")
    assert_installation(check_installation(**installed), package, "drift", matched=4, unexpected=1)
    record.unlink()
    assert_installation(
        check_installation(**installed), package, "drift", matched=4, missing=1, unexpected=1
    )


def test_installed_drift_counts_unapproved_subtree_once(installed, check_installation):
    site, package = installed["site_packages"], installed["package"]
    code = site / package
    info = site / f"{package}-1.2.3.dist-info"
    (info / "WHEEL").unlink()
    (info / "METADATA").write_bytes(b"short")
    (info / "private.txt").touch()
    (code / "direct_url.json").touch()  # Installer exceptions apply only inside dist-info.
    (code / "loose.pyc").touch()
    cache = code / "__pycache__"
    cache.mkdir()
    (cache / "a.pyc").touch()
    (cache / "b.pyc").touch()
    report = check_installation(**installed)
    assert_installation(report, package, "drift", matched=2, changed=1, missing=1, unexpected=4)
    assert "private.txt" not in json.dumps(report)


@pytest.mark.parametrize("malformed_zip", [False, True])
def test_installed_wrong_pin_precedes_zip_and_layout(installed, check_installation, malformed_zip):
    class UnreadablePath:
        def __fspath__(self):
            pytest.fail("installation accessed before checking the wheel pin")

    if malformed_zip:
        installed["wheel"].write_bytes(b"not a ZIP archive")
    else:
        installed["expected_sha256"] = hashlib.sha256(b"different wheel").hexdigest()
    installed["site_packages"] = installed["data_root"] = UnreadablePath()
    report = check_installation(**installed)
    assert_installation(report, installed["package"], "wheel_pin_mismatch", matched=0)


@pytest.mark.parametrize("pin", [None, "a" * 63, "A" * 64, "g" * 64])
def test_installed_malformed_pin_is_not_drift(installed, check_installation, pin):
    installed["expected_sha256"] = pin
    with pytest.raises(ValueError):
        check_installation(**installed)


def test_installed_match_requires_reviewed_source(installed, check_installation):
    (installed["root"] / installed["package"] / "__init__.py").write_bytes(b"# stale\n")
    with pytest.raises(ValueError):
        check_installation(**installed)


@pytest.mark.parametrize("sample", ["lurescope"], indirect=True)
@pytest.mark.parametrize("installed", ["prefix", "target"], indirect=True)
def test_installed_shared_data_remapping(installed, check_installation):
    prefix = installed.pop("data_root")
    with pytest.raises(ValueError):
        check_installation(**installed)
    installed["data_root"] = prefix
    (prefix / "share/unrelated").mkdir()
    assert_installation(check_installation(**installed), "lurescope", "match", matched=6)

    shared = prefix / "share/lurescope"
    (shared / "notice.txt").write_bytes(b"edited")
    (shared / "spec").rename(prefix / "removed-spec")
    (shared / "extra.txt").touch()
    assert_installation(
        check_installation(**installed),
        "lurescope",
        "drift",
        matched=4,
        changed=1,
        missing=1,
        unexpected=1,
    )


def _replace_with_symlink(path, tmp_path):
    target = path.rename(tmp_path / "original")
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")


@pytest.mark.parametrize(
    "relative",
    [
        ".",
        "{p}",
        "{p}/__init__.py",
        "{p}-1.2.3.dist-info",
        "{p}-1.2.3.dist-info/RECORD",
        "{p}-1.2.3.dist-info/INSTALLER",
    ],
)
def test_installed_symlinks_rejected(installed, check_installation, tmp_path, relative):
    path = installed["site_packages"] / relative.format(p=installed["package"])
    if path.name == "INSTALLER":
        path.touch()
    _replace_with_symlink(path, tmp_path)
    with pytest.raises(ValueError):
        check_installation(**installed)


@pytest.mark.parametrize("sample", ["lurescope"], indirect=True)
@pytest.mark.parametrize("installed", ["prefix"], indirect=True)
@pytest.mark.parametrize("relative", [".", "share", "share/lurescope", "share/lurescope/spec"])
def test_installed_data_symlinks_rejected(installed, check_installation, tmp_path, relative):
    _replace_with_symlink(installed["data_root"] / relative, tmp_path)
    with pytest.raises(ValueError):
        check_installation(**installed)


def test_installed_unapproved_directory_not_traversed(installed, check_installation, tmp_path):
    package = installed["package"]
    extra = installed["site_packages"] / package / "extra"
    extra.mkdir()
    (extra / "nested").touch()
    _replace_with_symlink(extra / "nested", tmp_path)
    assert_installation(check_installation(**installed), package, "drift", matched=4, unexpected=1)


def test_installed_record_must_be_regular(installed, check_installation):
    record = installed["site_packages"] / f"{installed['package']}-1.2.3.dist-info/RECORD"
    record.unlink()
    record.mkdir()
    with pytest.raises(ValueError):
        check_installation(**installed)


def test_installed_special_file_rejected(installed, check_installation):
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs unavailable")
    os.mkfifo(installed["site_packages"] / installed["package"] / "unexpected")
    with pytest.raises(ValueError):
        check_installation(**installed)
