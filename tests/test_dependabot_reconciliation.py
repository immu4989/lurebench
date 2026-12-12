"""Offline retained-alert comparisons must not claim GitHub resolution or safety."""

import importlib.util
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "alert_comparison", ROOT / "scripts/reconcile_dependabot.py",
)
review = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(review)
PROJECT = b'[project]\nname="example"\nversion="1.0"\n'
REPOSITORY = "example/project"


def lock(*versions, package="pillow"):
    text = '[[package]]\nname="example"\nversion="1.0"\nsource={editable="."}\n'
    for value in versions:
        text += (f'[[package]]\nname="{package}"\nversion="{value}"\n'
                 'source={registry="https://pypi.org/simple"}\n')
    return text.encode()


def alert(number=1, name="Pillow", affected="<13.0.0", fixed="13.0.0"):
    return {
        "number": number, "state": "open",
        "html_url": f"https://github.com/{REPOSITORY}/security/dependabot/{number}",
        "dependency": {"package": {"name": name, "ecosystem": "pip"}, "manifest_path": "uv.lock"},
        "security_advisory": {"ghsa_id": "GHSA-4j2p-28q2-5m79", "severity": "high",
                              "withdrawn_at": None},
        "security_vulnerability": {
            "package": {"name": name, "ecosystem": "pip"}, "vulnerable_version_range": affected,
            "first_patched_version": None if fixed is None else {"identifier": fixed},
        },
    }


def compare(alerts=None, versions=("13.0.0",)):
    return review.reconcile(PROJECT, lock(*versions), json.dumps(
        [alert()] if alerts is None else alerts).encode(), REPOSITORY)


@pytest.mark.parametrize("versions,range_text,status,affected", [
    (("12.3.0",), "<13.0.0", "affected", ["12.3.0"]),
    (("13.0.0",), "<13.0.0", "outside_reported_range", []),
    (("12.3.0", "13.0.0"), "<13.0.0", "affected", ["12.3.0"]),
    (("13.0.0",), "<=13.0.0", "affected", ["13.0.0"]),
    (("13.0.0",), ">=12, <14", "affected", ["13.0.0"]),
    (("13.0.0",), "==13.*", "affected", ["13.0.0"]),
    (("13.0.0",), "!=13.*", "outside_reported_range", []),
    (("13.0.0",), "~=13.0", "affected", ["13.0.0"]),
    (("1!13.0",), ">=1!12, <1!14", "affected", ["1!13.0"]),
    (("13.0.post1",), "<=13.0", "outside_reported_range", []),
    ((), "<13.0.0", "package_absent", []),
])
def test_version_membership_is_not_first_patch_comparison(versions, range_text, status, affected):
    report = compare([alert(affected=range_text, fixed=None)], versions)
    row = report["alerts"][0]
    assert row["status"] == status and row["affected_versions"] == affected
    assert row["reported_first_patched_version"] is None
    assert report["counts"][status] == 1
    assert report["status"] == ("affected" if affected else "no_reported_range_matches")
    assert any("not_all_vulnerabilities_fixed" in x for x in report["limitations"])


@pytest.mark.parametrize("version_text", ["13rc1", "13.dev1", "13+private"])
def test_nonfinal_locked_versions_are_not_a_false_clear(version_text):
    result = compare(versions=(version_text,))
    assert result["status"] == "incomplete"
    assert result["alerts"][0]["reason"] == "nonfinal_or_local_version_requires_review"


@pytest.mark.parametrize("versions,affected", [
    (("1.14.0",), ["1.14.0"]),
    (("1.15.0",), []),
    (("1.16.0",), []),
    (("1.14.0", "1.16.0"), ["1.14.0"]),
])
def test_accelerate_range_cutoff_never_becomes_a_reported_fix(
    tmp_path, capsys, versions, affected,
):
    """Retained advisory-shaped fixture, not a live audit or upstream exploit."""
    value = alert(name="accelerate", affected="<=1.14.0", fixed=None)
    value["security_advisory"]["severity"] = "medium"
    (tmp_path / "pyproject.toml").write_bytes(PROJECT)
    (tmp_path / "uv.lock").write_bytes(lock(*versions, package="accelerate"))
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([value]))
    output = tmp_path / "report.json"
    args = ["--root", str(tmp_path), "--alerts", str(alerts),
            "--repository", REPOSITORY]
    expected_exit = 1 if affected else 0
    assert review.main([*args, "--out", str(output)]) == expected_exit
    summary = json.loads(capsys.readouterr().out)
    report = json.loads(output.read_bytes())
    row = report["alerts"][0]
    assert row["reported_first_patched_version"] is None
    assert row["reported_range"] == "<=1.14.0"
    assert row["locked_versions"] == list(versions)
    assert row["affected_versions"] == affected
    assert row["status"] == ("affected" if affected else "outside_reported_range")
    assert summary["status"] == report["status"] == (
        "affected" if affected else "no_reported_range_matches"
    )
    assert ("outside_reported_range_not_all_vulnerabilities_fixed_or_github_alert_closed"
            in report["limitations"])
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert review.main([*args, "--verify", str(output)]) == expected_exit
    assert before == {p.name: p.read_bytes() for p in tmp_path.iterdir()}


@pytest.mark.parametrize("range_text", ["<12,>=13", "==12,!=12", ">=13,<13", "==12.*,>=13"])
def test_self_contradictory_advisory_ranges_require_review(range_text):
    report = compare([alert(affected=range_text)])
    assert report["status"] == "incomplete"
    assert report["alerts"][0]["reason"] == "empty_version_range_requires_review"


@pytest.mark.parametrize("range_text", ["<13rc1", "==13+private", ">=13.dev1", "===13",
                                        "<=12 || >=14", "*", "13", " "])
def test_unsupported_range_is_explicitly_incomplete(range_text):
    report = compare([alert(affected=range_text)])
    assert report["status"] == "incomplete"
    assert report["counts"]["not_evaluated"] == 1


@pytest.mark.parametrize("mutation,reason", [
    (lambda a: a["dependency"].update(manifest_path="requirements.txt"), "different_manifest"),
    (lambda a: a["security_advisory"].update(withdrawn_at="2026-11-01T00:00:00Z"),
     "withdrawn_advisory_requires_review"),
])
def test_supported_input_but_unsupported_scope_is_not_ignored(mutation, reason):
    value = alert()
    mutation(value)
    report = compare([value])
    assert report["status"] == "incomplete" and report["alerts"][0]["reason"] == reason


def test_unsupported_ecosystem_and_local_root_stay_in_report():
    values = [alert(1, "@example/tool"), alert(2, "example")]
    for field in ("dependency", "security_vulnerability"):
        values[0][field]["package"]["ecosystem"] = "npm"
    rows = compare(values)["alerts"]
    assert [r["reason"] for r in rows] == [
        "unsupported_ecosystem", "local_project_not_public_registry_pin",
    ]


@pytest.mark.parametrize("mutation", [
    lambda a: a.update(number=True), lambda a: a.update(number=0),
    lambda a: a.update(number=2**53), lambda a: a.update(state="fixed"),
    lambda a: a.update(html_url="https://github.com/another/repo/security/dependabot/1"),
    lambda a: a["security_advisory"].update(ghsa_id="not-an-advisory"),
    lambda a: a["security_advisory"].update(severity="approved"),
    lambda a: a["security_vulnerability"]["package"].update(name="another-package"),
    lambda a: a["security_vulnerability"]["package"].update(ecosystem="npm"),
    lambda a: a["security_vulnerability"].update(first_patched_version={"identifier": "invalid"}),
    lambda a: a["security_vulnerability"].update(vulnerable_version_range=True),
    lambda a: a["dependency"].update(manifest_path="uv.lock\nprivate-value"),
])
def test_malformed_claims_do_not_become_reports(mutation):
    value = alert()
    mutation(value)
    with pytest.raises(ValueError):
        compare([value])


def test_duplicate_alert_numbers_and_duplicate_lock_identities_reject():
    with pytest.raises(ValueError, match="duplicate"):
        compare([alert(), alert()])
    with pytest.raises(ValueError, match="duplicate"):
        compare(versions=("13.0.0", "13.0.0"))


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'[NaN]', b'[1e999]', b'["\\ud800"]',
                                b'{"\\ud800":1}'])
def test_ambiguous_json_is_rejected(raw):
    with pytest.raises(ValueError):
        review.reconcile(PROJECT, lock("13"), raw, REPOSITORY)


def test_empty_or_paginated_nested_arrays_cannot_claim_complete_comparison():
    assert compare([])["status"] == "incomplete"
    with pytest.raises((ValueError, TypeError)):
        compare([[alert()]])


def test_alert_order_and_package_case_do_not_change_decisions():
    first = [alert(2, "PILLOW"), alert(1, "pillow")]
    second = list(reversed(first))
    a, b = compare(first), compare(second)
    assert a["alerts"] == b["alerts"]
    assert a["sources"]["alerts_sha256"] != b["sources"]["alerts_sha256"]


@pytest.mark.parametrize("field,limit", [("MAX_BYTES", 1), ("MAX_ALERTS", 0),
                                         ("MAX_COMPARISONS", 0)])
def test_bounded_admission(monkeypatch, field, limit):
    monkeypatch.setattr(review, field, limit)
    with pytest.raises(ValueError):
        compare()


def test_pinned_parser_is_required(monkeypatch):
    monkeypatch.setattr(review, "version", lambda name: "unreviewed")
    with pytest.raises(ValueError, match="packaging"):
        compare()


def test_incomplete_comparison_retains_known_affected_findings():
    other = alert(2)
    other["dependency"]["manifest_path"] = "another.lock"
    report = compare([alert(fixed=None), other], ("12.3.0",))
    assert report["status"] == "incomplete"
    assert report["counts"]["affected"] == report["counts"]["not_evaluated"] == 1
    assert report["alerts"][0]["reported_first_patched_version"] is None


@pytest.mark.parametrize("repository", ["", "../other", "owner/repo/extra", "owner/with space",
                                       "owner/repo\n", "https://github.com/owner/repo"])
def test_unsupported_repository_identity_fails(repository):
    with pytest.raises(ValueError):
        review.reconcile(PROJECT, lock("13"), json.dumps([alert()]).encode(), repository)


def test_incomplete_and_clear_reports_preserve_distinct_cli_exits(inputs):
    root, alerts, output = inputs
    args = ["--root", str(root), "--alerts", str(alerts), "--repository", REPOSITORY]
    alerts.write_text("[]")
    assert review.main([*args, "--out", str(output)]) == 2
    assert output.is_file()
    assert review.main([*args, "--verify", str(output)]) == 2
    alerts.write_text(json.dumps([alert()]))
    (root / "uv.lock").write_bytes(lock("13.0.0"))
    other = root / "outside-range.json"
    assert review.main([*args, "--out", str(other)]) == 0
    assert review.main([*args, "--verify", str(other)]) == 0


def test_report_altered_during_verification_fails_without_repair(inputs, monkeypatch):
    root, alerts, output = inputs
    review.compare_files(root, alerts, REPOSITORY, output=output)
    original = review.reconcile

    def change(*args):
        result = original(*args)
        output.write_bytes(output.read_bytes() + b"\n")
        return result

    monkeypatch.setattr(review, "reconcile", change)
    with pytest.raises(ValueError, match="does not match"):
        review.compare_files(root, alerts, REPOSITORY, verify=output)
    assert output.read_bytes().endswith(b"\n\n")


def test_symlink_input_and_existing_output_are_not_replaced(inputs):
    root, alerts, output = inputs
    alias = root / "alias.json"
    try:
        alias.symlink_to(alerts)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError):
        review.compare_files(root, alias, REPOSITORY, output=output)
    assert not output.exists()
    output.symlink_to(alerts)
    before = alerts.read_bytes()
    with pytest.raises(FileExistsError):
        review.compare_files(root, alerts, REPOSITORY, output=output)
    assert alerts.read_bytes() == before


def test_output_limit_withholds_report(inputs, monkeypatch):
    root, alerts, output = inputs
    monkeypatch.setattr(review, "_encode", lambda value: b"x" * (review.MAX_BYTES + 1))
    with pytest.raises(ValueError, match="output byte limit"):
        review.compare_files(root, alerts, REPOSITORY, output=output)
    assert not output.exists()


@pytest.fixture
def inputs(tmp_path):
    (tmp_path / "pyproject.toml").write_bytes(PROJECT)
    (tmp_path / "uv.lock").write_bytes(lock("12.3.0"))
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([alert(fixed=None)]))
    return tmp_path, alerts, tmp_path / "report.json"


def test_private_report_readonly_replay_and_unresolved_exit_code(inputs):
    root, alerts, output = inputs
    args = ["--root", str(root), "--alerts", str(alerts), "--repository", REPOSITORY]
    assert review.main([*args, "--out", str(output)]) == 1
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    assert review.main([*args, "--verify", str(output)]) == 1
    assert before == {p.name: p.read_bytes() for p in root.iterdir()}
    if os.name == "posix":
        assert output.stat().st_mode & 0o077 == 0
    assert review.main([*args, "--out", str(output)]) == 2
    assert output.read_bytes() == before["report.json"]


def test_altered_report_is_never_repaired(inputs):
    root, alerts, output = inputs
    report = review.compare_files(root, alerts, REPOSITORY, output=output)
    report["status"] = "no_reported_range_matches"
    output.write_bytes(review._encode(report))
    before = output.read_bytes()
    with pytest.raises(ValueError, match="does not match"):
        review.compare_files(root, alerts, REPOSITORY, verify=output)
    assert output.read_bytes() == before


def test_input_mutation_before_publication_withholds_output(inputs, monkeypatch):
    root, alerts, output = inputs
    original = review.reconcile

    def change(*args):
        report = original(*args)
        alerts.write_bytes(alerts.read_bytes() + b"\n")
        return report

    monkeypatch.setattr(review, "reconcile", change)
    with pytest.raises(ValueError, match="changed during"):
        review.compare_files(root, alerts, REPOSITORY, output=output)
    assert not output.exists()


def test_network_and_project_imports_are_not_needed(monkeypatch):
    import socket
    import subprocess

    def forbidden(*args, **kwargs):
        pytest.fail("offline comparison attempted external execution or network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    before = deepcopy(alert())
    assert compare([before])["status"] == "no_reported_range_matches"
    assert before == alert()
