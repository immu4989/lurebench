"""Validate installed dependency declarations using only synthetic pip inspect metadata."""

import importlib.util
from pathlib import Path

import pytest
from packaging.markers import default_environment

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/dependency_closure.py"
SPEC = importlib.util.spec_from_file_location("dependency_closure", SCRIPT)
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)


def distribution(name, **fields):
    return {"metadata": {"metadata_version": "2.4", "name": name, "version": "1.0", **fields}}


def check(**fields):
    installed = [distribution("demo-app", **fields)]
    return closure.check_closure("demo-app", [], default_environment(), installed)


@pytest.mark.parametrize("fields", [{}, {"requires_dist": [], "provides_extra": []}])
def test_optional_declarations_can_be_absent(fields):
    assert check(**fields) == {
        "status": "match",
        "counts": {"reachable": 1, "active_requirements": 0, "issues": 0},
        "issues": [],
    }


@pytest.mark.parametrize("field,value", [
    ("requires_dist", None),
    ("requires_dist", "base-lib"),
    ("requires_dist", {}),
    ("requires_dist", ["base-lib", None]),
    ("requires_dist", [""]),
    ("requires_dist", ["not a requirement"]),
    ("requires_dist", ["base-lib[bad!]"]),
    ("requires_dist", ["helper[Plot_Tools,plot.tools]"]),
    ("requires_dist", ["base-lib>=invalid"]),
    ("requires_dist", ["base-lib===1.0"]),
    ("requires_dist", ['helper @ file:///offline/helper.whl ; python_version < "0"']),
    ("requires_dist", ['helper; "dev" in dependency_groups']),
    ("provides_extra", None),
    ("provides_extra", "plots"),
    ("provides_extra", {}),
    ("provides_extra", ["plots", 1]),
    ("provides_extra", [""]),
    ("provides_extra", ["-plots"]),
    ("provides_extra", ["plots."]),
    ("provides_extra", ["bad extra"]),
    ("provides_extra", ["plots", "plots"]),
    ("provides_extra", ["Plot_Tools", "plot.tools"]),
    ("requires_python", None),
    ("requires_python", [">=3.11"]),
    ("requires_python", ""),
    ("requires_python", "   "),
    ("requires_python", ">=invalid"),
    ("requires_python", ">=3,===3.11"),
])
@pytest.mark.parametrize("reachable", [True, False], ids=["reachable", "unreachable"])
def test_invalid_metadata_rejected_on_every_distribution(field, value, reachable):
    installed = [
        distribution("demo-app", requires_dist=["base-lib"] if reachable else []),
        distribution("base-lib", **{field: value}),
    ]
    with pytest.raises(ValueError):
        closure.check_closure("demo-app", [], default_environment(), installed)


@pytest.mark.parametrize("requirement", [
    'helper; python_version >=',
    'helper; extra = "plots"',
    'helper; unknown_marker == "yes"',
    'helper; "plots" in extras',
    'helper; extra in extras',
    'helper; python_full_version == implementation_version',
    'helper; python_version === "3.12"',
    'helper; "a" == "a"',
    'helper; extra == "plots" or (os_name == sys_platform and extra == "dev")',
    'helper; extra == "plots" and "dev" in dependency_groups',
    'helper>=1,===1.0; extra == "plots"',
    "helper @ https://example.invalid/helper.whl",
    'helper @ https://example.invalid/helper.whl ; extra == "plots"',
])
def test_invalid_or_unsupported_requirements_rejected_before_marker_filtering(requirement):
    with pytest.raises(ValueError):
        check(provides_extra=["plots"], requires_dist=[requirement])


def test_variable_looking_literals_and_reversed_comparisons_are_valid():
    report = check(requires_dist=[
        'helper; "sys_platform" == os_name', 'helper; extra == "extras"',
        'helper; "===" == platform_system',
    ])
    assert report["status"] == "match"
    assert report["counts"]["active_requirements"] == 0


def test_requires_dist_count_limit_includes_duplicate_inactive_clauses():
    clause = 'helper; python_version < "0"'
    assert check(requires_dist=[clause] * 2048)["status"] == "match"
    with pytest.raises(ValueError):
        check(requires_dist=[clause] * 2049)


def test_requirement_length_limit_counts_original_text():
    suffix = '; python_version < "0"'
    clause = "helper".ljust(4096 - len(suffix)) + suffix
    assert check(requires_dist=[clause])["status"] == "match"
    with pytest.raises(ValueError):
        check(requires_dist=["x" + clause])


def test_provides_extra_count_limit():
    extras = [f"feature-{index}" for index in range(256)]
    assert check(provides_extra=extras)["status"] == "match"
    with pytest.raises(ValueError):
        check(provides_extra=[*extras, "one-more"])
