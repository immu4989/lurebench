"""Opt-in, offline CLI checks against this checkout's lock and synthetic alerts only."""

import json
import os
import subprocess
import sys
import tomllib
from importlib.metadata import distributions
from pathlib import Path

import pytest
from packaging.markers import default_environment
from packaging.utils import canonicalize_name, canonicalize_version

ROOT = Path(__file__).resolve().parents[1]
UV = os.environ.get("LURE_PROFILE_UV")
pytestmark = pytest.mark.skipif(
    UV is None, reason="set LURE_PROFILE_UV to the absolute path of approved uv 0.12.3"
)
PROFILES = {
    "lurebench": ("llamaguard", "accelerate", "1.14.0", {"torch", "transformers"}),
    "lurescope": ("viz", "pillow", "13.0.0", {"matplotlib"}),
}


def _alert(repository, name, version, number=1, manifest="uv.lock"):
    package = {"ecosystem": "pip", "name": name}
    return {
        "number": number,
        "state": "open",
        "html_url": f"https://github.com/{repository}/security/dependabot/{number}",
        "dependency": {"package": package, "manifest_path": manifest},
        "security_advisory": {
            "ghsa_id": "GHSA-2222-3333-4444", "severity": "medium", "withdrawn_at": None,
        },
        "security_vulnerability": {
            "package": package,
            "vulnerable_version_range": f"<={version}",
            "first_patched_version": None,
        },
    }


def _installed():
    # The runner may already have frameworks installed. Only inspect distribution metadata.
    return sorted((dist.name, dist.version) for dist in distributions())


def _run(script, repository, alerts, code, *options):
    inputs = [ROOT / "pyproject.toml", ROOT / "uv.lock", alerts]
    if "--verify" in options:
        inputs.append(options[options.index("--verify") + 1])
    before = {path: path.read_bytes() for path in inputs}
    installed = _installed()
    result = subprocess.run(
        [
            sys.executable, "-B", "-I", "-X", "importtime", ROOT / "scripts" / script,
            "--root", ".", "--repository", repository, "--alerts", alerts, *options,
        ],
        cwd=ROOT,
        env={**os.environ, "UV_OFFLINE": "1", "UV_PYTHON_DOWNLOADS": "never", "PIP_NO_INDEX": "1"},
        capture_output=True, text=True, timeout=90,
    )
    assert {path: path.read_bytes() for path in inputs} == before
    assert _installed() == installed
    # Observe the actual isolated child, not pytest's sys.modules.
    imports = {
        line.rsplit("|", 1)[-1].strip().split(".")[0]
        for line in result.stderr.splitlines() if line.startswith("import time:")
    }
    assert result.returncode == code, result.stdout + result.stderr
    assert "packaging" in imports
    assert imports.isdisjoint({
        "lurebench", "lurescope", "accelerate", "torch", "transformers", "PIL", "matplotlib",
        "sklearn", "fastapi", "numpy", "scipy", "joblib", "uvicorn",
    })
    return result.stdout


def _target():
    uv = Path(UV)
    assert uv.is_absolute() and uv.is_file() and os.access(uv, os.X_OK), (
        "LURE_PROFILE_UV must point to an approved executable by absolute path"
    )
    with (ROOT / "pyproject.toml").open("rb") as stream:
        project = tomllib.load(stream)["project"]["name"]
    return project, *PROFILES[project]


@pytest.mark.parametrize("selected", [False, True], ids=["core", "extra"])
def test_real_lock_dependency_profiles(tmp_path, selected):
    project, extra, package, version, frameworks = _target()
    repository = f"example/{project}"
    match = _alert(repository, package, version)
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([match]), encoding="utf-8")

    # Keep the entire independent universal-lock finding, even with nothing selected.
    reference = tmp_path / "lock.json"
    _run("reconcile_dependabot.py", repository, alerts, 1, "--out", reference)
    lock = json.loads(reference.read_bytes())
    assert lock["alerts"][0]["affected_versions"] == [version]

    def profile(code, *options):
        _run("check_dependency_profile.py", repository, alerts, code, "--uv", UV, *options)

    flags = ["--extra", extra] if selected else []
    output = tmp_path / "report.json"
    code = 1 if selected else 0
    profile(code, *flags, "--out", output)
    report = json.loads(output.read_bytes())
    assert report["schema"] == "lure-dependency-profile-v1"
    assert report["repository"] == repository
    assert report["extras"] == ([extra] if selected else [])
    assert report["status"] == ("affected" if selected else "no_reported_profile_matches")
    assert report["limitations"]
    assert report["lock_comparison"] == lock
    assert report["alerts"] == [{
        "alert_number": 1, "package": package,
        "selected_version": canonicalize_version(version) if selected else None,
        "status": "affected" if selected else "not_selected",
    }]
    assert report["counts"] == {
        "supplied_alerts": 1, "affected": int(selected), "not_selected": int(not selected),
        "outside_reported_range": 0, "not_evaluated": 0,
    }

    inventory = report["inventory"]
    assert set(inventory) == {
        "format", "parser", "requirements_sha256", "environment", "selected_packages",
        "selected_count", "excluded_marker_lines",
    }
    assert inventory["format"] == "lure-audit-inventory-v1"
    assert inventory["parser"] == "packaging==26.3"
    assert inventory["environment"] == default_environment()
    rows = inventory["selected_packages"]
    pins = {row["name"]: row["version"] for row in rows}
    assert inventory["selected_count"] == len(rows) == len(pins)
    for name, pin in pins.items():
        assert name == canonicalize_name(name)
        assert pin == canonicalize_version(pin)
    assert pins.keys().isdisjoint({project, "pytest", "ruff"})
    if project == "lurescope":
        assert {"fastapi", "lurebench", "scikit-learn", "httptools"} <= pins.keys()
        # Both universal pins are present in the lock; only one per package applies.
        expected = ("2.4.6", "1.17.1") if sys.version_info < (3, 12) else ("2.5.2", "1.18")
        assert (pins["numpy"], pins["scipy"]) == expected
    elif not selected:
        assert pins == {}
    if selected:
        assert pins[package] == canonicalize_version(version)
        assert frameworks <= pins.keys()
    else:
        assert pins.keys().isdisjoint(frameworks | {package})
    profile(code, *flags, "--verify", output)

    if selected:
        profile(2, "--verify", output)  # An extra's report is not a core report.
        changed = tmp_path / "changed.json"
        changed.write_bytes(output.read_bytes() + b"\n")
        profile(2, *flags, "--verify", changed)


def test_single_cpu_profile_excludes_accelerate_without_hiding_lock_finding(tmp_path):
    project, _, package, version, frameworks = _target()
    repository = f"example/{project}"
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([_alert(repository, package, version)]), encoding="utf-8")
    output = tmp_path / "single-cpu.json"
    for mode in ("--out", "--verify"):
        _run("check_dependency_profile.py", repository, alerts, 0, "--uv", UV,
             "--extra", "llamaguard-cpu", mode, output)
    report = json.loads(output.read_bytes())
    assert report["lock_comparison"]["counts"]["affected"] == 1
    assert report["counts"]["not_selected"] == 1
    selected = {row["name"] for row in report["inventory"]["selected_packages"]}
    assert frameworks <= selected and package not in selected


@pytest.mark.parametrize("mixed", [False, True], ids=["empty", "mixed"])
def test_incomplete_snapshot_on_real_lock(tmp_path, mixed):
    project, extra, package, version, _ = _target()
    repository = f"example/{project}"
    snapshot = []
    if mixed:
        snapshot = [
            _alert(repository, package, version),
            _alert(repository, package, version, number=2, manifest="another.lock"),
        ]
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps(snapshot), encoding="utf-8")
    output = tmp_path / "report.json"
    _run(
        "check_dependency_profile.py", repository, alerts, 2,
        "--uv", UV, "--extra", extra, "--out", output,
    )
    report = json.loads(output.read_bytes())
    assert report["status"] == "incomplete"
    assert report["counts"]["supplied_alerts"] == len(snapshot)
    assert report["counts"]["affected"] == report["counts"]["not_evaluated"] == int(mixed)


def _pip_profile(tmp_path, *flags):
    project, _, package, version, _ = _target()
    repository = f"example/{project}"
    alerts = tmp_path / "alerts.json"
    alerts.write_text(json.dumps([_alert(repository, package, version)]))
    plan = tmp_path / "plan.json"
    _run("check_dependency_profile.py", repository, alerts, 0, "--uv", UV, *flags, "--out", plan)
    return repository, alerts, json.loads(plan.read_bytes())


def _pip_inspect(target, proposed, headers, *, stale=False, unexpected=False):
    """Produce pip's real format from synthetic metadata, without installing anything."""
    # Keep metadata_location fixed when replaying with a changed declaration.
    target.mkdir(exist_ok=True)

    def add(name, version, headers=()):
        info = target / f"{name.replace('-', '_')}-{version}.dist-info"
        info.mkdir(exist_ok=True)
        (info / "METADATA").write_text(
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
            + "".join(f"{header}\n" for header in headers)
            + "\nprivate-metadata-test-sentinel\n",
            encoding="utf-8",
        )

    with (ROOT / "pyproject.toml").open("rb") as stream:
        root = tomllib.load(stream)["project"]
    extras = root["optional-dependencies"]
    optional = [
        f"{requirement}; extra == '{extra}'"
        for extra, requirements in extras.items()
        for requirement in requirements
    ]
    if stale:
        # Omit just one unselected requirement, keeping its extra and the same root version.
        optional.pop()
    requirements = [*root["dependencies"], *optional]
    add(root["name"], root["version"], [
        f"Requires-Python: {root['requires-python']}",
        *(f"Provides-Extra: {extra}" for extra in extras),
        *(f"Requires-Dist: {requirement}" for requirement in requirements),
    ])
    for item in proposed["inventory"]["selected_packages"]:
        add(item["name"], item["version"], headers.get(item["name"], ()))
    if unexpected:
        _, package, version, _ = PROFILES[root["name"]]
        add(package, version)

    raw = subprocess.check_output([
        os.environ["LURE_PROFILE_PIP"], "-B", "-I", "-m", "pip", "--isolated",
        "--disable-pip-version-check", "--no-cache-dir", "inspect", "--path", target,
    ], timeout=45)
    assert json.loads(raw)["pip_version"] == "26.3"
    assert b"private-metadata-test-sentinel" in raw
    return raw, requirements


@pytest.mark.skipif("LURE_PROFILE_PIP" not in os.environ, reason="opt in with pinned pip Python")
@pytest.mark.parametrize("case", ["match", "stale", "unexpected"])
def test_real_pip_inspect_detects_package_and_metadata_drift(tmp_path, case):
    repository, alerts, proposed = _pip_profile(tmp_path)
    script = "check_dependency_profile.py"
    target = tmp_path / "site-packages"
    stale = case == "stale"
    unexpected = case == "unexpected"
    raw, requirements = _pip_inspect(target, proposed, {}, stale=stale, unexpected=unexpected)
    snapshot = tmp_path / "inspect.json"
    snapshot.write_bytes(raw)
    output = tmp_path / "installed.json"
    drift = stale or unexpected
    for operation in ("--out", "--verify"):
        _run(script, repository, alerts, int(drift), "--uv", UV, "--inspect", snapshot,
             operation, output)
    report = json.loads(output.read_bytes())
    assert report["schema"] == "lure-installed-profile-v2"
    assert report["status"] == ("drift" if drift else "matches_profile")
    assert report["project_metadata"] == {
        "status": "drift" if stale else "match",
        "checks": {"requires_python": True, "provides_extra": True, "requires_dist": not stale},
    }
    assert report["profile"] == proposed
    assert report["alert_counts"]["affected"] == int(unexpected)
    assert report["counts"] == {
        "match": proposed["inventory"]["selected_count"] + 1,
        "missing": 0, "version_mismatch": 0, "unexpected": int(unexpected), "source_review": 0,
    }
    rendered = output.read_text()
    assert "private-metadata-test-sentinel" not in rendered
    assert str(target) not in rendered
    assert all(requirement not in rendered for requirement in requirements)
    assert snapshot.read_bytes() == raw


def _closure_stubs(pins):
    # Synthetic train metadata, not evidence about the installed wheels.
    if not pins:
        return {}, 0
    assert pins == {"joblib", "numpy", "scikit-learn", "scipy", "threadpoolctl"}
    headers = {
        "scikit-learn": [
            "Requires-Dist: joblib>=1.2", "Requires-Dist: numpy>=1.19",
            "Requires-Dist: scipy>=1.6", "Requires-Dist: threadpoolctl>=3.1",
        ],
        "scipy": ["Requires-Dist: numpy>=1.24"],
    }
    # Two active train clauses on the root, four on scikit-learn and one on scipy.
    return headers, 2 + 4 + 1


@pytest.mark.skipif("LURE_PROFILE_PIP" not in os.environ, reason="opt in with pinned pip Python")
@pytest.mark.parametrize("flags", [(), ("--extra", "train")], ids=["core", "train"])
def test_real_pip_inspect_closure(tmp_path, flags):
    repository, alerts, proposed = _pip_profile(tmp_path, *flags)
    pins = {item["name"] for item in proposed["inventory"]["selected_packages"]}
    headers, active = _closure_stubs(pins)
    script = "check_dependency_profile.py"
    target = tmp_path / "site-packages"

    def check(label, metadata, issues):
        raw, _ = _pip_inspect(target, proposed, metadata)
        snapshot = tmp_path / f"{label}-inspect.json"
        snapshot.write_bytes(raw)
        options = ["--uv", UV, *flags, "--inspect", snapshot]
        baseline = tmp_path / f"{label}-v2.json"
        summary_v2 = json.loads(_run(script, repository, alerts, 0, *options, "--out", baseline))
        v2 = json.loads(baseline.read_bytes())
        assert v2["schema"] == "lure-installed-profile-v2"
        assert v2["status"] == "matches_profile"
        assert v2["project_metadata"]["status"] == "match"
        assert v2["alert_counts"]["affected"] == 0
        assert v2["profile"] == proposed
        assert "closure" not in v2 and "closure" not in summary_v2

        closure = {
            "status": "drift" if issues else "match",
            "counts": {"reachable": len(pins) + 1, "active_requirements": active,
                       "issues": len(issues)},
        }
        status = "drift" if issues else "matches_profile"
        code = 1 if issues else 0
        output = tmp_path / f"{label}-v3.json"
        for operation in ("--out", "--verify"):
            stdout = _run(script, repository, alerts, code, *options,
                          "--check-closure", operation, output)
            # Keep all existing counts and never include the issue list on stdout.
            assert json.loads(stdout) == {**summary_v2, "status": status, "closure": closure}
        report = json.loads(output.read_bytes())
        assert report["schema"] == "lure-installed-profile-v3"
        assert report["status"] == status
        assert report["closure"] == {**closure, "issues": issues}
        for key in ("profile", "inspect_sha256", "pip_version", "project_metadata", "packages",
                    "counts", "alerts", "alert_counts"):
            assert report[key] == v2[key]
        root_only = "root_dependency_declarations_only_not_build_or_transitive_metadata"
        assert set(v2["limitations"]) - {root_only} <= set(report["limitations"])
        rendered = output.read_text() + stdout
        assert "private-metadata-test-sentinel" not in rendered
        assert str(target) not in rendered
        assert "numpy<2" not in rendered
        assert snapshot.read_bytes() == raw
        return snapshot, output

    _, clean = check("match", headers, [])
    if not flags:
        assert not pins  # Core has only the root; train supplies the transitive case.
        return
    # Change only a transitive requirement, leaving every installed pin intact.
    changed = {**headers, "scipy": ["Requires-Dist: numpy<2"]}
    snapshot, _ = check("drift", changed, [{"package": "scipy", "kind": "version_mismatch"}])
    _run(script, repository, alerts, 2, "--uv", UV, *flags, "--inspect", snapshot,
         "--check-closure", "--verify", clean)
