"""Reachability and drift from synthetic pip inspect metadata only."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/dependency_closure.py"
SPEC = importlib.util.spec_from_file_location("dependency_closure", SCRIPT)
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)


@pytest.fixture
def environment():
    return {
        "implementation_name": "cpython",
        "implementation_version": "3.11.8",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "platform_python_implementation": "CPython",
        "platform_release": "6.1.0",
        "platform_system": "Linux",
        "platform_version": "#1 SMP",
        "python_full_version": "3.11.8",
        "python_version": "3.11",
        "sys_platform": "linux",
    }


def distribution(name, version="1.0", **metadata):
    return {
        "metadata": {"metadata_version": "2.4", "name": name, "version": version, **metadata},
        "metadata_location": f"/example/{name}-{version}.dist-info",
        "installer": "pip",
    }


def report(reachable, active, *issues):
    return {
        "status": "drift" if issues else "match",
        "counts": {
            "reachable": reachable,
            "active_requirements": active,
            "issues": len(issues),
        },
        "issues": [{"package": package, "kind": kind} for package, kind in issues],
    }


def test_cycle_revisits_engine_for_new_extras_but_not_repeated_contexts(environment):
    installed = [
        distribution(
            "Demo_App", provides_extra=["reports"],
            requires_dist=['Engine[fast_path]; extra == "reports"'],
        ),
        distribution(
            "engine", provides_extra=["fast-path", "archive", "reports"],
            requires_dist=[
                'base-lib; extra == ""',
                'adapter[json]; extra == "fast-path"',
                'writer[gzip]; extra == "archive"',
                'not-inherited; extra == "reports"',
            ],
        ),
        distribution(
            "adapter", provides_extra=["json"],
            requires_dist=['engine[archive]; extra == "json"'],
        ),
        distribution(
            "writer", provides_extra=["gzip"],
            requires_dist=['zip-lib; extra == "gzip"', 'engine[fast-path]; extra == "gzip"'],
        ),
        distribution("base-lib"),
        distribution("zip-lib"),
    ]
    assert closure.check_closure("demo-app", ["reports"], environment, installed) == report(6, 7)


@pytest.mark.parametrize("reverse", [False, True])
def test_diamond_unions_extras_and_counts_each_active_list_entry_once(environment, reverse):
    branches = ["left", "right"]
    if reverse:
        branches.reverse()
    installed = [
        distribution("demo-app", requires_dist=branches),
        distribution("left", requires_dist=["Shared.Lib[pdf]~=1.4"]),
        distribution("right", requires_dist=["shared_lib[svg]>=1.5,!=1.6"]),
        distribution(
            "shared-lib", "1.5.1", provides_extra=["pdf", "svg", "preview"],
            requires_dist=[
                "common", "common",
                'vector; extra == "pdf" or extra == "svg"',
                'pdf-lib; extra == "pdf"',
                'svg-lib; extra == "svg"',
                'unused; extra == "preview"',
            ],
        ),
        distribution("common"),
        distribution("vector"),
        distribution("pdf-lib"),
        distribution("svg-lib"),
    ]
    if reverse:
        installed.reverse()
    # Four edges into the diamond, five active entries on the shared distribution.
    assert closure.check_closure("demo-app", [], environment, installed) == report(8, 9)


def test_marker_guards_apply_to_extra_requests_even_when_base_is_reachable(environment):
    installed = [
        distribution(
            "demo-app", provides_extra=["plots"],
            requires_dist=[
                "backend",
                'backend[fast]; extra == "plots" and python_full_version >= "3.11.8"',
            ],
        ),
        distribution(
            "backend", provides_extra=["fast"],
            requires_dist=[
                'native; extra == "fast" and sys_platform == "linux"',
                'other; extra == "fast" and sys_platform != "linux"',
            ],
        ),
        distribution("native"),
    ]
    earlier = {**environment, "python_full_version": "3.11.7", "implementation_version": "3.11.7"}
    inactive = report(2, 1, ("native", "unreachable"))
    assert closure.check_closure("demo-app", [], environment, installed) == inactive
    assert closure.check_closure("demo-app", ["plots"], earlier, installed) == inactive
    assert closure.check_closure("demo-app", ["plots"], environment, installed) == report(3, 3)


def test_later_path_checks_its_own_constraint_on_an_already_reached_target(environment):
    installed = [
        distribution("demo-app", requires_dist=["common>=1", "plugin"]),
        distribution(
            "common", "1.9", provides_extra=["export"],
            requires_dist=['writer; extra == "export"'],
        ),
        distribution("plugin", requires_dist=["common[export]>=2"]),
        distribution("writer"),
    ]
    assert closure.check_closure("demo-app", [], environment, installed) == report(
        4, 4, ("plugin", "version_mismatch"),
    )


def test_missing_extras_are_reported_on_the_provider_and_never_activated(environment):
    installed = [
        distribution(
            "demo-app", provides_extra=["plots"],
            requires_dist=[
                'chart-lib[fast,offline]; extra == "plots"',
                'unselected-root; extra == "print"',
            ],
        ),
        distribution(
            "Chart.Lib", provides_extra=["fast"],
            requires_dist=[
                'accelerator; extra == "fast"',
                'unselected-child; extra == "offline"',
            ],
        ),
        distribution("accelerator"),
    ]
    assert closure.check_closure("demo-app", ["plots", "print"], environment, installed) == report(
        3, 2, ("chart-lib", "missing_extra"), ("demo-app", "missing_extra"),
    )


def test_unmet_requirements_identify_sources_and_still_follow_mismatched_targets(environment):
    installed = [
        distribution("demo-app", requires_dist=["Plugin.Lib"]),
        distribution(
            "Plugin_Lib",
            requires_dist=["engine[io]>=2,<3", "engine!=1.0", "absent-one", "absent-two"],
        ),
        distribution(
            "engine", provides_extra=["io"],
            requires_dist=['reader; extra == "io"'],
        ),
        distribution("reader", requires_dist=["absent-one"]),
    ]
    expected = report(
        4, 7,
        ("plugin-lib", "missing_requirement"),
        ("plugin-lib", "version_mismatch"),
        ("reader", "missing_requirement"),
    )
    assert closure.check_closure("demo-app", [], environment, installed) == expected
    assert closure.check_closure("demo-app", [], environment, installed[::-1]) == expected


def test_python_checks_include_unreachable_cycle_but_its_requirements_are_inactive(environment):
    installed = [
        distribution("demo-app", requires_python=">=3.11.8,<3.12", requires_dist=["core"]),
        distribution("core", requires_python="!=3.11.8"),
        distribution("Spare_B", requires_dist=["spare-a", "absent", "core>=2"]),
        distribution("Spare.A", requires_python=">=3.12", requires_dist=["spare-b"]),
    ]
    assert closure.check_closure("demo-app", [], environment, installed) == report(
        2, 1,
        ("core", "python_mismatch"),
        ("spare-a", "python_mismatch"),
        ("spare-a", "unreachable"),
        ("spare-b", "unreachable"),
    )


def test_missing_root_leaves_inventory_unreachable(environment):
    assert closure.check_closure("demo-app", [], environment, []) == report(
        0, 0, ("demo-app", "missing_root"),
    )
    installed = [distribution("other", requires_dist=["absent"])]
    assert closure.check_closure("demo-app", [], environment, installed) == report(
        0, 0, ("demo-app", "missing_root"), ("other", "unreachable"),
    )
