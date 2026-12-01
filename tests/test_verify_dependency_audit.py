"""Offline evidence replay: inconsistent hashes and recomputed false claims fail."""

import importlib.util
import json
import socket
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_audit_script", ROOT / "scripts/verify_dependency_audit.py"
)
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)
coverage = review._load("check_audit_coverage")

LINUX = {
    "implementation_name": "cpython",
    "implementation_version": "3.11.11",
    "os_name": "posix",
    "platform_machine": "x86_64",
    "platform_release": "6.8.0",
    "platform_system": "Linux",
    "platform_version": "synthetic",
    "python_full_version": "3.11.11",
    "platform_python_implementation": "CPython",
    "python_version": "3.11",
    "sys_platform": "linux",
}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def fixture(tmp_path, *, kind="runtime", findings=0):
    bundle = tmp_path / "audit"
    bundle.mkdir()
    if kind == "runtime":
        sources = {
            "pyproject.toml": b'[project]\nname = "example"\n',
            "uv.lock": (
                '[[package]]\nname = "example"\nversion = "1.0"\n'
                'source = { editable = "." }\n'
                '[[package]]\nname = "public"\nversion = "1.0"\n'
                'source = { registry = "https://pypi.org/simple" }\n'
            ).encode(),
        }
        requirements = b"public==1.0\nother==2 ; sys_platform == 'win32'\n"
        name, ver = "public", "1.0"
    else:
        sources = {
            "pyproject.toml": (
                '[project]\nname = "lurebench"\nversion = "1.0.0"\n'
                '[build-system]\nrequires = ["hatchling"]\n'
                'build-backend = "hatchling.build"\n'
            ).encode(),
            "build-requirements.in": b"hatchling==1.33.0\n",
            "build-requirements.txt": (
                "hatchling==1.33.0 --hash=sha256:" + "a" * 64 + "\n"
            ).encode(),
        }
        requirements = sources["build-requirements.txt"]
        name, ver = "hatchling", "1.33.0"
    inventory = encode(coverage.inventory(requirements, environment=LINUX))
    report = encode(
        {
            "dependencies": [
                {
                    "name": name,
                    "version": ver,
                    "vulns": [{"id": "TEST-FINDING", "fix_versions": []}] if findings else [],
                }
            ]
        }
    )
    files = {
        **sources,
        "requirements.txt": requirements,
        "inventory.json": inventory,
        "pip-audit.json": report,
        "coverage.json": encode(coverage.reconcile(inventory, report, environment=LINUX)),
    }
    record = {
        "format": "lure-dependency-audit-v1",
        "started_at": "2026-11-30T01:00:00+00:00",
        "finished_at": "2026-11-30T01:01:00+00:00",
        "status": "known_vulnerabilities" if findings else "no_known_vulnerabilities",
        "auditor": "pip-audit==2.10.1",
        "coverage_parser": "packaging==26.3",
        "python": "3.11.11",
        "platform": "Linux",
        "machine": "x86_64",
        "inventory_kind": kind,
        "scope": sorted(review.SCOPES[kind])[0],
        "hashes": {key: review._digest(raw) for key, raw in files.items()},
        "expected_packages": 1,
        "checked_packages": 1,
        "vulnerabilities": findings,
        "skipped_packages": 0,
        "inventory_exit_code": 0,
        "audit_exit_code": int(bool(findings)),
        "coverage_exit_code": 0,
    }
    if kind == "runtime":
        record["export_exit_code"] = 0
    for key, raw in files.items():
        (bundle / key).write_bytes(raw)
    (bundle / "audit-record.json").write_bytes(encode(record))
    return bundle


def mutate_record(bundle, field, value):
    path = bundle / "audit-record.json"
    record = json.loads(path.read_bytes())
    record[field] = value
    path.write_bytes(encode(record))


def replace_bound_file(bundle, filename, raw):
    (bundle / filename).write_bytes(raw)
    path = bundle / "audit-record.json"
    record = json.loads(path.read_bytes())
    record["hashes"][filename] = review._digest(raw)
    path.write_bytes(encode(record))


@pytest.mark.parametrize("kind", ["runtime", "build"])
@pytest.mark.parametrize("findings", [0, 1])
def test_replays_other_environment_read_only_without_network_or_subprocess(
    tmp_path, monkeypatch, kind, findings
):
    bundle = fixture(tmp_path, kind=kind, findings=findings)
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in bundle.iterdir()}

    def denied(*args, **kwargs):
        raise AssertionError("offline verifier attempted external work")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "create_connection", denied)
    monkeypatch.setattr(subprocess, "run", denied)
    monkeypatch.setattr(subprocess, "Popen", denied)
    result = review.verify(bundle)
    assert result["matches_replay"] is True
    assert result["authenticated"] is result["advisories_refreshed"] is False
    assert result["source_inputs_match"] is None
    assert result["vulnerabilities"] == findings
    assert before == {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in bundle.iterdir()}


@pytest.mark.parametrize(
    "field,value",
    [
        ("checked_packages", True),
        ("expected_packages", 1.0),
        ("vulnerabilities", False),
        ("skipped_packages", False),
        ("audit_exit_code", False),
        ("inventory_exit_code", 1),
        ("coverage_exit_code", 1),
        ("export_exit_code", 1),
        ("status", "incomplete"),
        ("status", "known_vulnerabilities"),
        ("auditor", "pip-audit==1"),
        ("coverage_parser", "packaging==0"),
        ("scope", "government approved"),
        ("platform", "Windows"),
        ("python", "3.12.0"),
        ("machine", "arm64"),
        ("started_at", "2026-11-30T01:02:00+00:00"),
        ("started_at", "2026-11-30T01:00:00"),
        ("finished_at", None),
        ("inventory_kind", "../private"),
        ("hashes", {}),
    ],
)
def test_inconsistent_record_rejected(tmp_path, field, value):
    bundle = fixture(tmp_path)
    mutate_record(bundle, field, value)
    with pytest.raises((ValueError, TypeError)):
        review.verify(bundle)


@pytest.mark.parametrize(
    "filename",
    [
        "pyproject.toml",
        "uv.lock",
        "requirements.txt",
        "inventory.json",
        "pip-audit.json",
        "coverage.json",
    ],
)
def test_changed_bytes_missing_files_and_symlinks_reject(tmp_path, filename):
    bundle = fixture(tmp_path)
    path = bundle / filename
    original = path.read_bytes()
    path.write_bytes(original + b"\n")
    with pytest.raises(ValueError, match="changed"):
        review.verify(bundle)
    path.unlink()
    with pytest.raises(ValueError):
        review.verify(bundle)
    outside = tmp_path / "outside"
    outside.write_bytes(original)
    path.symlink_to(outside)
    with pytest.raises(ValueError):
        review.verify(bundle)


@pytest.mark.parametrize(
    "filename,field,value",
    [
        ("inventory.json", "selected_count", True),
        ("inventory.json", "excluded_marker_lines", 0),
        ("inventory.json", "selected_packages", [{"name": "other", "version": "1"}]),
        ("coverage.json", "checked_count", True),
        ("coverage.json", "missing_packages", ["public"]),
        ("coverage.json", "status", "incomplete"),
        ("coverage.json", "report_sha256", "0" * 64),
    ],
)
def test_rehashed_false_derived_claims_reject(tmp_path, filename, field, value):
    bundle = fixture(tmp_path)
    payload = json.loads((bundle / filename).read_bytes())
    payload[field] = value
    replace_bound_file(bundle, filename, encode(payload))
    with pytest.raises(ValueError):
        review.verify(bundle)


@pytest.mark.parametrize("filename", ["inventory.json", "coverage.json", "pip-audit.json"])
@pytest.mark.parametrize(
    "raw", [b'{"secret":1,"secret":2}', b'{"secret":NaN}', b'{"secret":1e999}']
)
def test_rehashed_invalid_json_rejected(tmp_path, filename, raw):
    bundle = fixture(tmp_path)
    replace_bound_file(bundle, filename, raw)
    with pytest.raises(ValueError):
        review.verify(bundle)


def test_hidden_findings_reject_even_when_clean_summary_claimed(tmp_path):
    bundle = fixture(tmp_path, findings=1)
    mutate_record(bundle, "status", "no_known_vulnerabilities")
    mutate_record(bundle, "vulnerabilities", 0)
    mutate_record(bundle, "audit_exit_code", 0)
    with pytest.raises(ValueError, match="counts"):
        review.verify(bundle)


@pytest.mark.parametrize(
    "filename,raw",
    [
        ("build-requirements.in", b"hatchling==1.0\n"),
        ("build-requirements.txt", b"hatchling==1.33.0\n"),
        ("requirements.txt", b"hatchling==1.0\n"),
    ],
)
def test_rehashed_build_profile_changes_reject(tmp_path, filename, raw):
    bundle = fixture(tmp_path, kind="build")
    replace_bound_file(bundle, filename, raw)
    with pytest.raises(ValueError):
        review.verify(bundle)


def test_source_match_is_optional_explicit_and_exact(tmp_path):
    bundle = fixture(tmp_path)
    source = tmp_path / "source"
    source.mkdir()
    for name in ("pyproject.toml", "uv.lock"):
        (source / name).write_bytes((bundle / name).read_bytes())
    assert review.verify(bundle, source=source)["source_inputs_match"] is True
    (source / "pyproject.toml").write_bytes(b"changed")
    with pytest.raises(ValueError, match="source inputs"):
        review.verify(bundle, source=source)


def test_unknown_record_fields_and_hash_paths_reject_without_reading_them(tmp_path):
    bundle = fixture(tmp_path)
    record = json.loads((bundle / "audit-record.json").read_bytes())
    record["hashes"]["../private"] = "a" * 64
    (bundle / "audit-record.json").write_bytes(encode(record))
    with pytest.raises(ValueError, match="record"):
        review.verify(bundle)


@pytest.mark.parametrize("findings", [0, 1])
def test_cli_preserves_finding_exit_status(tmp_path, capsys, findings):
    bundle = fixture(tmp_path, findings=findings)
    assert review.main([str(bundle)]) == findings
    output = json.loads(capsys.readouterr().out)
    assert output["vulnerabilities"] == findings and output["matches_replay"] is True


def test_cli_redacts_paths_and_bad_input_values(tmp_path, capsys):
    bundle = fixture(tmp_path)
    mutate_record(bundle, "scope", "PRIVATE_CANARY")
    assert review.main([str(bundle)]) == 2
    output = capsys.readouterr().out
    assert "PRIVATE_CANARY" not in output and str(bundle) not in output
    assert json.loads(output)["matches_replay"] is False


def test_wrong_parser_is_rejected_before_bundle_access(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "version", lambda name: "26.4")
    with pytest.raises(ValueError, match="packaging"):
        review.verify(tmp_path / "absent")


def test_record_size_and_structure_are_bounded(tmp_path, monkeypatch):
    bundle = fixture(tmp_path)
    monkeypatch.setattr(review, "MAX_RECORD_BYTES", 20)
    with pytest.raises(ValueError, match="bounded"):
        review.verify(bundle)


def test_bundle_directory_symlink_is_rejected(tmp_path):
    bundle = fixture(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(bundle, target_is_directory=True)
    with pytest.raises(ValueError):
        review.verify(link)


@pytest.mark.parametrize("kind,findings", [("runtime", 0), ("runtime", 1), ("build", 0)])
def test_real_isolated_cli_with_network_and_child_processes_forbidden(tmp_path, kind, findings):
    import sys

    bundle = fixture(tmp_path, kind=kind, findings=findings)
    code = """
import runpy, sys
def guard(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system"}:
        raise RuntimeError("external work forbidden")
sys.addaudithook(guard)
script, bundle = sys.argv[1:]
sys.argv = [script, bundle]
runpy.run_path(script, run_name="__main__")
"""
    before = {p.name: p.read_bytes() for p in bundle.iterdir()}
    process = subprocess.run(
        [
            sys.executable,
            "-B",
            "-I",
            "-c",
            code,
            str(ROOT / "scripts/verify_dependency_audit.py"),
            str(bundle),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert process.returncode == findings, process.stderr
    assert json.loads(process.stdout)["matches_replay"] is True
    assert not process.stderr
    assert before == {p.name: p.read_bytes() for p in bundle.iterdir()}


def test_workflow_replay_is_offline_and_keeps_finding_failures_visible():
    text = (ROOT / ".github/workflows/dependency-audit.yml").read_text()
    assert "uv tool run --offline" in text
    assert "python -B -I scripts/verify_dependency_audit.py" in text
    assert "--source ." in text
    assert "continue-on-error" not in text and "|| true" not in text
    assert (
        text.index("python scripts/audit_dependencies.py")
        < text.index("python -B -I scripts/verify_dependency_audit.py")
        < text.index("Retain audit inputs")
    )
    for filename in ("scripts/verify_dependency_audit.py", "tests/test_verify_dependency_audit.py"):
        assert text.count("- " + filename + "\n") == 2


def test_self_consistent_selected_package_must_exist_in_runtime_lock(tmp_path):
    bundle = fixture(tmp_path)
    raw = (bundle / "uv.lock").read_bytes().replace(b'version = "1.0"', b'version = "2.0"')
    replace_bound_file(bundle, "uv.lock", raw)
    with pytest.raises(ValueError, match="absent from retained lock"):
        review.verify(bundle)


def test_bundle_python_code_is_never_loaded(tmp_path):
    bundle = fixture(tmp_path)
    (bundle / "check_audit_coverage.py").write_text("raise AssertionError('bundle code executed')")
    (bundle / "audit_dependencies.py").write_text("raise AssertionError('bundle code executed')")
    assert review.verify(bundle)["matches_replay"] is True
