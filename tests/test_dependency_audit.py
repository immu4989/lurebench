"""Offline contract tests for the dependency audit orchestration, not its database."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "dependency_audit_script",
    ROOT / "scripts/audit_dependencies.py",
)
audit_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit_module)

COVERAGE_SPEC = importlib.util.spec_from_file_location(
    "audit_coverage_script",
    ROOT / "scripts/check_audit_coverage.py",
)
coverage_module = importlib.util.module_from_spec(COVERAGE_SPEC)
COVERAGE_SPEC.loader.exec_module(coverage_module)


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "pyproject.toml").write_text('[project]\nname = "example"\n')
    (root / "uv.lock").write_text(
        '[[package]]\nname = "example"\nversion = "1.0"\nsource = { editable = "." }\n'
        '[[package]]\nname = "public"\nversion = "1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    return root


def fake_run(
    monkeypatch,
    *,
    report=None,
    export_code=0,
    audit_code=0,
    mutate=None,
    failure=None,
    requirements_text="public==1.0\n",
):
    calls = []
    if report is None:
        report = {"dependencies": [{"name": "public", "version": "1.0", "vulns": []}], "fixes": []}

    def run(command, **kwargs):
        calls.append((command, kwargs))
        if failure is not None:
            raise failure
        if "export" in command:
            if not export_code:
                output = Path(command[command.index("--output-file") + 1])
                output.write_text(requirements_text)
            return SimpleNamespace(returncode=export_code)
        if "--requirements" in command or "--inventory" in command:
            output = Path(command[command.index("--out") + 1])
            try:
                if "--requirements" in command:
                    source = Path(command[command.index("--requirements") + 1])
                    result = coverage_module.inventory(source.read_bytes())
                else:
                    source = Path(command[command.index("--inventory") + 1])
                    audited = Path(command[command.index("--report") + 1])
                    result = coverage_module.reconcile(source.read_bytes(), audited.read_bytes())
            except (ValueError, TypeError, AttributeError, KeyError):
                return SimpleNamespace(returncode=2)
            output.write_text(json.dumps(result))
            return SimpleNamespace(returncode=1 if result.get("status") == "incomplete" else 0)
        output = Path(command[command.index("--output") + 1])
        output.write_text(json.dumps(report))
        if mutate:
            mutate(kwargs["cwd"])
        return SimpleNamespace(returncode=audit_code)

    monkeypatch.setattr(audit_module.subprocess, "run", run)
    return calls


def record(output):
    return json.loads((output / "audit-record.json").read_text())


def test_success_records_exact_inputs_and_safe_tool_arguments(project, tmp_path, monkeypatch):
    calls = fake_run(monkeypatch)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out, uv="reviewed-uv") == 0
    result = record(out)
    assert result["status"] == "no_known_vulnerabilities"
    assert result["checked_packages"] == 1
    assert result["vulnerabilities"] == result["skipped_packages"] == 0
    for filename, digest in result["hashes"].items():
        path = project / filename if filename in {"uv.lock", "pyproject.toml"} else out / filename
        assert digest == audit_module._digest(path.read_bytes())
    assert len(result["hashes"]) == 6
    export, inventory, audit, coverage = [call[0] for call in calls]
    assert "--requirements" in inventory and "--inventory" in coverage
    assert "-I" in inventory and "-I" in coverage
    assert export[:2] == ["reviewed-uv", "export"]
    for flag in ("--locked", "--offline", "--all-extras", "--all-groups", "--no-emit-project"):
        assert flag in export
    for flag in ("--no-deps", "--disable-pip", "--strict"):
        assert flag in audit
    assert audit[audit.index("--from") + 1] == "pip-audit==2.10.1"
    assert audit[audit.index("--python") + 1] == audit_module.sys.executable
    for command in (inventory, audit, coverage):
        assert command[command.index("--with") + 1] == "packaging==26.3"
    for command, kwargs in calls:
        assert "--fix" not in command and "--ignore-vuln" not in command
        assert kwargs["timeout"] == audit_module.STAGE_TIMEOUT_SECONDS
        assert kwargs.get("shell", False) is False
    assert str(project) not in json.dumps(result)


def test_vulnerability_is_failure_even_without_a_fixed_version(project, tmp_path, monkeypatch):
    fake_run(
        monkeypatch,
        audit_code=1,
        report={
            "dependencies": [
                {
                    "name": "public",
                    "version": "1.0",
                    "vulns": [{"id": "TEST-1", "fix_versions": []}],
                }
            ]
        },
    )
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 1
    assert record(out)["status"] == "known_vulnerabilities"
    assert record(out)["vulnerabilities"] == 1


@pytest.mark.parametrize(
    "reported",
    [
        [{"name": "public", "version": "1.0", "vulns": []}],
        [
            {"name": "public", "version": "1.0", "vulns": []},
            {"name": "other", "version": "999", "vulns": []},
        ],
        [
            {"name": "public", "version": "1.0", "vulns": []},
            {"name": "unrelated", "version": "2", "vulns": []},
        ],
    ],
)
def test_clean_report_must_cover_the_exact_selected_inventory(
    project, tmp_path, monkeypatch, reported
):
    lock = project / "uv.lock"
    lock.write_text(
        lock.read_text() + '\n[[package]]\nname = "other"\nversion = "2"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    fake_run(
        monkeypatch, requirements_text="public==1.0\nother==2\n", report={"dependencies": reported}
    )
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert record(out)["status"] == "incomplete"


@pytest.mark.parametrize(
    "report,code",
    [
        ({"dependencies": []}, 0),
        ({"dependencies": [{"name": "public", "skip_reason": "unavailable"}]}, 0),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": []}]}, 1),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": [{"id": "TEST"}]}]}, 0),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": []}]}, 2),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": []}] * 2}, 0),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": None}]}, 0),
        ({"dependencies": [{"name": "public", "version": "1", "vulns": [{}]}]}, 1),
        ({"dependencies": "not-a-list"}, 0),
        ({}, 0),
    ],
)
def test_incomplete_never_becomes_clean(project, tmp_path, monkeypatch, report, code):
    fake_run(monkeypatch, report=report, audit_code=code)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert record(out)["status"] == "incomplete"


def test_export_failure_does_not_invoke_advisory_service(project, tmp_path, monkeypatch):
    calls = fake_run(monkeypatch, export_code=2)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert len(calls) == 1
    assert record(out)["failed_stage"] == "export"


@pytest.mark.parametrize(
    "source",
    [
        'registry = "https://private.example/simple"',
        'git = "https://example.test/package.git"',
        'editable = "../private"',
    ],
)
def test_nonpublic_dependencies_rejected_before_network(project, tmp_path, monkeypatch, source):
    lock = project / "uv.lock"
    lock.write_text(lock.read_text().replace('registry = "https://pypi.org/simple"', source))
    calls = fake_run(monkeypatch)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert calls == []
    assert record(out)["failed_stage"] == "inputs"


@pytest.mark.parametrize("filename", ["uv.lock", "pyproject.toml"])
def test_changing_inputs_invalidates_result(project, tmp_path, monkeypatch, filename):
    def mutate(root):
        with (root / filename).open("a") as stream:
            stream.write("\n# changed\n")

    fake_run(monkeypatch, mutate=mutate)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert record(out)["status"] == "incomplete"


def test_changing_export_invalidates_result(project, tmp_path, monkeypatch):
    out = tmp_path / "audit"
    fake_run(monkeypatch, mutate=lambda root: (out / "requirements.txt").write_text("other==2\n"))
    assert audit_module.audit(project, out) == 2
    assert record(out)["status"] == "incomplete"


@pytest.mark.parametrize("failure", [FileNotFoundError(), subprocess.TimeoutExpired("uv", 240)])
def test_process_failures_retain_incomplete_record(project, tmp_path, monkeypatch, failure):
    fake_run(monkeypatch, failure=failure)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert record(out)["status"] == "incomplete"


def test_existing_output_is_not_overwritten(project, tmp_path, monkeypatch):
    calls = fake_run(monkeypatch)
    out = tmp_path / "audit"
    out.mkdir()
    (out / "audit-record.json").write_text("retained")
    with pytest.raises(FileExistsError):
        audit_module.audit(project, out)
    assert (out / "audit-record.json").read_text() == "retained"
    assert not calls


def test_audit_workflow_is_read_only_and_retains_failed_reports():
    workflow = ROOT / ".github/workflows/dependency-audit.yml"
    text = workflow.read_text()
    assert "contents: read" in text
    assert "contents: write" not in text and "id-token:" not in text
    assert "continue-on-error" not in text and "pull_request_target:" not in text
    assert 'python-version: ["3.11", "3.12", "3.13"]' in text
    assert "if: always()" in text
    assert "python scripts/audit_dependencies.py" in text
    assert "uv sync" not in text


@pytest.mark.parametrize(
    "requirements",
    [
        "public>=1",
        "private @ https://private.example/package.whl",
        "-r secret.txt",
        "public==1 ; extra == 'unresolved'",
    ],
)
def test_unsupported_export_is_rejected_before_advisory_lookup(
    project, tmp_path, monkeypatch, requirements
):
    calls = fake_run(monkeypatch, requirements_text=requirements)
    out = tmp_path / "audit"
    assert audit_module.audit(project, out) == 2
    assert len(calls) == 2
    assert record(out)["failed_stage"] == "inventory"
    assert not (out / "pip-audit.json").exists()


def test_audit_workflow_tracks_coverage_implementation_and_has_stage_budget():
    text = (ROOT / ".github/workflows/dependency-audit.yml").read_text()
    assert text.count("- scripts/check_audit_coverage.py") == 2
    assert text.count("- tests/test_audit_coverage.py") == 2
    assert "timeout-minutes: 20" in text


@pytest.fixture
def build_project(tmp_path):
    root = tmp_path / "build-project"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        '[project]\nname = "lurebench"\nversion = "1.2.3"\n'
        '[build-system]\nbuild-backend = "hatchling.build"\nrequires = ["hatchling"]\n'
    )
    (root / "build-requirements.in").write_text("hatchling==1.33.0\n")
    (root / "build-requirements.txt").write_text(
        "hatchling==1.33.0 --hash=sha256:" + "a" * 64 + "\n"
        "packaging==26.4 --hash=sha256:" + "b" * 64 + "\n"
    )
    return root


def build_report():
    return {
        "dependencies": [
            {"name": "hatchling", "version": "1.33.0", "vulns": []},
            {"name": "packaging", "version": "26.4", "vulns": []},
        ]
    }


def test_build_audit_checks_declared_pins_without_runtime_lock_or_install(
    build_project, tmp_path, monkeypatch
):
    calls = fake_run(monkeypatch, report=build_report())
    out = tmp_path / "audit"
    assert audit_module.audit(build_project, out, scope="build") == 0
    result = record(out)
    assert result["inventory_kind"] == "build"
    assert "not runtime" in result["scope"]
    assert result["expected_packages"] == result["checked_packages"] == 2
    assert len(result["hashes"]) == 7
    assert len(calls) == 3
    assert "export_exit_code" not in result
    assert not (build_project / "uv.lock").exists()
    for filename, digest in result["hashes"].items():
        assert digest == audit_module._digest((out / filename).read_bytes())
    for filename in ("pyproject.toml", "build-requirements.in", "build-requirements.txt"):
        assert (out / filename).read_bytes() == (build_project / filename).read_bytes()
    assert (out / "requirements.txt").read_bytes() == (out / "build-requirements.txt").read_bytes()
    for command, _ in calls:
        assert not {"export", "sync", "install", "build", "--fix", "--ignore-vuln"} & set(command)


@pytest.mark.parametrize("kind", ["missing", "extra", "version", "skip", "duplicate"])
def test_build_audit_rejects_inexact_report(build_project, tmp_path, monkeypatch, kind):
    report = build_report()
    rows = report["dependencies"]
    if kind == "missing":
        rows.pop()
    elif kind == "extra":
        rows.append({"name": "other", "version": "1", "vulns": []})
    elif kind == "version":
        rows[1]["version"] = "26.3"
    elif kind == "skip":
        rows[1] = {"name": "packaging", "skip_reason": "unavailable"}
    else:
        rows.append(rows[0])
    fake_run(monkeypatch, report=report)
    out = tmp_path / "audit"
    assert audit_module.audit(build_project, out, scope="build") == 2
    assert record(out)["status"] == "incomplete"


@pytest.mark.parametrize("code,expected", [(0, 2), (1, 1), (2, 2)])
def test_build_findings_cannot_be_hidden(build_project, tmp_path, monkeypatch, code, expected):
    report = build_report()
    report["dependencies"][0]["vulns"] = [{"id": "TEST-BUILD", "fix_versions": []}]
    fake_run(monkeypatch, report=report, audit_code=code)
    out = tmp_path / "audit"
    assert audit_module.audit(build_project, out, scope="build") == expected
    assert record(out)["vulnerabilities"] == 1


@pytest.mark.parametrize(
    "filename,value",
    [
        ("build-requirements.txt", "hatchling==1.33.0\n"),
        ("build-requirements.txt", "hatchling @ https://private.example/tool.whl\n"),
        ("build-requirements.txt", "--index-url https://private.example/simple\n"),
        (
            "build-requirements.txt",
            "hatchling==1.33.0; python_version > '3' --hash=sha256:" + "a" * 64,
        ),
        ("build-requirements.in", "hatchling==1.0\n"),
        ("pyproject.toml", '[project]\nname = "unknown"\nversion = "1.0.0"\n'),
    ],
)
def test_bad_build_inputs_rejected_before_any_tool(
    build_project, tmp_path, monkeypatch, filename, value
):
    (build_project / filename).write_text(value)
    calls = fake_run(monkeypatch)
    out = tmp_path / "audit"
    assert audit_module.audit(build_project, out, scope="build") == 2
    assert not calls
    assert record(out)["failed_stage"] == "inputs"


@pytest.mark.parametrize("retained", [False, True])
@pytest.mark.parametrize(
    "filename",
    [
        "pyproject.toml",
        "build-requirements.in",
        "build-requirements.txt",
    ],
)
def test_build_input_mutation_invalidates_clean_report(
    build_project, tmp_path, monkeypatch, retained, filename
):
    out = tmp_path / "audit"

    def mutate(root):
        path = (out if retained else root) / filename
        path.write_bytes(path.read_bytes() + b"\n# changed\n")

    fake_run(monkeypatch, report=build_report(), mutate=mutate)
    assert audit_module.audit(build_project, out, scope="build") == 2
    assert record(out)["status"] == "incomplete"


@pytest.mark.parametrize("filename", ["pyproject.toml", "uv.lock"])
def test_runtime_audit_retains_and_binds_source_snapshot(project, tmp_path, monkeypatch, filename):
    out = tmp_path / "audit"
    fake_run(monkeypatch)
    assert audit_module.audit(project, out) == 0
    assert (out / filename).read_bytes() == (project / filename).read_bytes()
    second = tmp_path / "changed-audit"
    fake_run(monkeypatch, mutate=lambda root: (second / filename).write_text("changed"))
    assert audit_module.audit(project, second) == 2


def test_unknown_scope_does_not_create_output(project, tmp_path):
    out = tmp_path / "audit"
    with pytest.raises(ValueError, match="inventory"):
        audit_module.audit(project, out, scope="unknown")
    assert not out.exists()


def test_build_audit_cli_selects_build_inventory(build_project, tmp_path, monkeypatch, capsys):
    fake_run(monkeypatch, report=build_report())
    assert (
        audit_module.main(
            [
                "--root",
                str(build_project),
                "--out",
                str(tmp_path / "audit"),
                "--scope",
                "build",
            ]
        )
        == 0
    )
    assert "checked inventory" in capsys.readouterr().out


def test_workflow_checks_runtime_and_build_independently():
    text = (ROOT / ".github/workflows/dependency-audit.yml").read_text()
    assert "scope: [runtime, build]" in text
    assert "fail-fast: false" in text
    assert "--scope " in text and "matrix.scope" in text
    assert "name: dependency-audit-\u0024{{ matrix.scope }}-python-" in text
    for filename in (
        "build-requirements.in",
        "build-requirements.txt",
        "scripts/build_locked.py",
        "tests/test_locked_build.py",
    ):
        assert text.count("- " + filename + "\n") == 2
