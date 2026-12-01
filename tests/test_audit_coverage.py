"""Independent marker, parser and exact dependency-coverage regression cases."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "coverage_reference", ROOT / "scripts/check_audit_coverage.py"
)
coverage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coverage)


def serialized(value):
    return json.dumps(value).encode()


@pytest.mark.parametrize("platform", ["linux", "win32", "darwin"])
@pytest.mark.parametrize("python", ["3.11", "3.12", "3.13"])
def test_markers_select_exact_environment_not_all_locked_candidates(monkeypatch, platform, python):
    environment = coverage.default_environment()
    environment.update(
        sys_platform=platform, python_version=python, python_full_version=python + ".0"
    )
    monkeypatch.setattr(coverage, "default_environment", lambda: dict(environment))
    raw = (
        "base==1.0\n"
        "versioned==1 ; python_version < '3.12'\n"
        "versioned==2 ; python_version >= '3.12'\n"
        "linux-only==3 ; sys_platform == 'linux'\n"
        "windows-only==4 ; sys_platform == 'win32'\n"
    ).encode()
    result = coverage.inventory(raw)
    expected = {"base": "1", "versioned": "1" if python == "3.11" else "2"}
    if platform == "linux":
        expected["linux-only"] = "3"
    elif platform == "win32":
        expected["windows-only"] = "4"
    assert {row["name"]: row["version"] for row in result["selected_packages"]} == expected
    assert result["selected_count"] == len(expected)
    assert result["excluded_marker_lines"] == 5 - len(expected)
    assert result["environment"] == environment


def test_hashed_uv_export_continuations_and_comments_are_admitted():
    raw = (
        "# maintained uv export\nExample_Package==1.0.0 \\\n"
        " --hash=sha256:" + "a" * 64 + " \\\n --hash=sha256:" + "b" * 64 + "\n  # via parent\n"
    ).encode()
    result = coverage.inventory(raw)
    assert result["selected_packages"] == [{"name": "example-package", "version": "1"}]


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"# only comments\n",
        b"name",
        b"name>=1",
        b"name==1.*",
        b"name===1",
        b"name[extra]==1",
        b"name @ https://private.example/package.whl",
        b"--index-url https://private.example/simple\nname==1",
        b"-r other.txt",
        b"-e .",
        b"name==1 --trusted-host private.example",
        b"name==1 --hash=md5:abcd",
        b"name==1 --hash=sha256:bad",
        b"name==1 \\",
        b"name==1\nname==2",
        b"A_B==1\na-b==1",
        b"name==1 ; unsupported == 'x'",
        b"name==1 ; extra == 'x'",
        b"name==1 ; python_version < '0'",
    ],
)
def test_unsupported_or_ambiguous_requirements_fail_closed(raw):
    with pytest.raises((ValueError, KeyError)):
        coverage.inventory(raw)


def test_semantically_equivalent_package_names_and_versions_match():
    selected = coverage.inventory(b"Example_Package==1.0.0\n")
    report = {"dependencies": [{"name": "example-package", "version": "1", "vulns": []}]}
    compared = coverage.reconcile(serialized(selected), serialized(report))
    assert compared["status"] == "complete"
    assert compared["selected_count"] == compared["checked_count"] == 1


@pytest.mark.parametrize(
    "dependencies,field",
    [
        ([{"name": "a", "version": "1"}], "missing_packages"),
        ([{"name": "a", "version": "1"}, {"name": "b", "version": "9"}], "version_mismatches"),
        (
            [
                {"name": "a", "version": "1"},
                {"name": "b", "version": "2"},
                {"name": "c", "version": "3"},
            ],
            "unexpected_packages",
        ),
        (
            [{"name": "a", "version": "1"}, {"name": "b", "skip_reason": "missing"}],
            "skipped_packages",
        ),
    ],
)
def test_missing_wrong_extra_and_skipped_packages_are_not_complete(dependencies, field):
    selected = coverage.inventory(b"a==1\nb==2\n")
    result = coverage.reconcile(serialized(selected), serialized({"dependencies": dependencies}))
    assert result["status"] == "incomplete"
    assert result[field]


@pytest.mark.parametrize(
    "dependencies",
    [
        [],
        {},
        [{"name": "a-b", "version": "1"}, {"name": "A_B", "version": "1"}],
        [{"name": "bad name", "version": "1"}],
        [{"name": "a-b", "version": None}],
        [{"name": "a-b", "version": "not-a-version"}],
    ],
)
def test_invalid_report_identities_rejected(dependencies):
    selected = coverage.inventory(b"a-b==1\n")
    with pytest.raises(ValueError):
        coverage.reconcile(serialized(selected), serialized({"dependencies": dependencies}))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"dependencies":[],"dependencies":[]}',
        b'{"x":NaN}',
        b'{"x":1e999}',
        b"\xff",
    ],
)
def test_report_requires_unambiguous_finite_utf8_json(raw):
    with pytest.raises(ValueError):
        coverage.reconcile(serialized(coverage.inventory(b"a==1\n")), raw)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda value: value.update(selected_count=True),
        lambda value: value.update(selected_count=2),
        lambda value: value["selected_packages"].append({"name": "a", "version": "1"}),
        lambda value: value["environment"].update(sys_platform="different-environment"),
        lambda value: value.update(parser="packaging==unreviewed"),
    ],
)
def test_retained_inventory_must_be_for_this_environment_and_parser(mutation):
    selected = coverage.inventory(b"a==1\n")
    mutation(selected)
    with pytest.raises(ValueError):
        coverage.reconcile(
            serialized(selected), serialized({"dependencies": [{"name": "a", "version": "1"}]})
        )


def test_cli_preserves_existing_output(tmp_path):
    source, output = tmp_path / "requirements.txt", tmp_path / "inventory.json"
    source.write_bytes(b"a==1\n")
    assert coverage.main(["--requirements", str(source), "--out", str(output)]) == 0
    retained = output.read_bytes()
    with pytest.raises(SystemExit) as caught:
        coverage.main(["--requirements", str(source), "--out", str(output)])
    assert caught.value.code == 2
    assert output.read_bytes() == retained


def test_cli_reconciliation_reports_nonzero_with_diagnostic_artifact(tmp_path):
    inventory, report, output = (
        tmp_path / "inventory.json",
        tmp_path / "report.json",
        tmp_path / "coverage.json",
    )
    inventory.write_bytes(serialized(coverage.inventory(b"a==1\nb==2\n")))
    report.write_bytes(serialized({"dependencies": [{"name": "a", "version": "1"}]}))
    assert (
        coverage.main(
            ["--inventory", str(inventory), "--report", str(report), "--out", str(output)]
        )
        == 1
    )
    result = json.loads(output.read_bytes())
    assert result["status"] == "incomplete" and result["missing_packages"] == ["b"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("python_full_version", "not-a-version"),
        ("implementation_version", "bad"),
        ("python_version", "3.99"),
        ("sys_platform", None),
        ("platform_version", "bad\nvalue"),
        ("platform_machine", "x" * 1025),
    ],
)
def test_recorded_marker_context_rejects_malformed_values(field, value):
    context = coverage.default_environment()
    context[field] = value
    with pytest.raises(ValueError):
        coverage.inventory(b"a==1\n", environment=context)


@pytest.mark.parametrize("change", ["missing", "extra", "not-object"])
def test_recorded_marker_context_never_uses_local_defaults(change):
    context = coverage.default_environment()
    if change == "missing":
        del context["sys_platform"]
    elif change == "extra":
        context["extra"] = "unknown"
    else:
        context = []
    with pytest.raises(ValueError):
        coverage.inventory(b"a==1\n", environment=context)


def test_explicit_context_replays_foreign_platform_without_changing_default(monkeypatch):
    local = coverage.default_environment()
    local.update(sys_platform="darwin", platform_system="Darwin")
    monkeypatch.setattr(coverage, "default_environment", lambda: dict(local))
    foreign = {**local, "sys_platform": "win32", "platform_system": "Windows"}
    selected = coverage.inventory(
        b"windows-only==1 ; sys_platform == 'win32'\n", environment=foreign
    )
    raw = serialized(selected)
    report = serialized({"dependencies": [{"name": "windows-only", "version": "1"}]})
    assert coverage.reconcile(raw, report, environment=foreign)["status"] == "complete"
    with pytest.raises(ValueError, match="environment"):
        coverage.reconcile(raw, report)
    assert coverage.default_environment() == local
