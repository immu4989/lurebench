"""Work budgets and replay for closure over synthetic pip inspect metadata."""

import importlib.util
from copy import deepcopy
from pathlib import Path

import pytest
from packaging.markers import default_environment

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/dependency_closure.py"
SPEC = importlib.util.spec_from_file_location("dependency_closure", SCRIPT)
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)


def distribution(name, **fields):
    return {"metadata": {"metadata_version": "2.4", "name": name, "version": "1.0", **fields}}


def test_default_work_limits():
    assert closure.MAX_REQUIREMENTS == 50_000
    assert closure.MAX_EVALUATIONS == 250_000


@pytest.mark.parametrize("key", sorted(default_environment()))
def test_environment_requires_every_key_even_without_markers(key):
    environment = default_environment()
    del environment[key]
    with pytest.raises(ValueError):
        closure.check_closure("root", [], environment, [distribution("root")])


@pytest.mark.parametrize("override", [{"extra": "docs"}, {"platform_release": 1}])
def test_environment_rejects_extra_keys_and_non_text_values(override):
    environment = {**default_environment(), **override}
    with pytest.raises(ValueError):
        closure.check_closure("root", [], environment, [distribution("root")])


@pytest.mark.parametrize("reverse", [False, True])
def test_requirement_limit_includes_duplicate_inactive_and_unreachable_rows(monkeypatch, reverse):
    installed = [
        distribution("root", requires_dist=["core", "core", 'other; extra == "docs"']),
        distribution("core"),
        distribution("spare", requires_dist=["absent"]),
    ]
    if reverse:
        installed.reverse()
    # All four rows count toward admission, but only the root's three cost evaluations.
    monkeypatch.setattr(closure, "MAX_REQUIREMENTS", 4)
    monkeypatch.setattr(closure, "MAX_EVALUATIONS", 3)
    environment = default_environment()
    assert closure.check_closure("root", [], environment, installed) == {
        "status": "drift",
        "counts": {"reachable": 2, "active_requirements": 2, "issues": 1},
        "issues": [{"package": "spare", "kind": "unreachable"}],
    }
    monkeypatch.setattr(closure, "MAX_REQUIREMENTS", 3)
    with pytest.raises(ValueError):
        closure.check_closure("root", [], environment, installed)


@pytest.mark.parametrize("reverse", [False, True])
def test_cycle_charges_each_full_list_once_per_reached_context(monkeypatch, reverse):
    installed = [
        distribution(
            "root",
            provides_extra=["start", "late"],
            requires_dist=[
                "hub",
                'hub[io]; extra == "start"',
                'hub[io]; extra == "start"',
                'leaf; extra == "late"',
            ],
        ),
        distribution(
            "hub",
            provides_extra=["io", "unused"],
            requires_dist=['root[late]; extra == "io"', 'absent; extra == "unused"'],
        ),
        distribution("leaf"),
    ]
    if reverse:
        installed.reverse()
        for entry in installed:
            entry["metadata"].get("requires_dist", []).reverse()

    # Six declarations. Root (base, start, late) costs 3 * 4, hub (base, io)
    # costs 2 * 2. Only five rows activate, even though "hub" is always active.
    args = ("root", ["start"], default_environment(), installed)
    original = deepcopy(args)
    monkeypatch.setattr(closure, "MAX_REQUIREMENTS", 6)
    monkeypatch.setattr(closure, "MAX_EVALUATIONS", 15)
    with pytest.raises(ValueError):
        closure.check_closure(*args)
    assert args == original

    monkeypatch.setattr(closure, "MAX_EVALUATIONS", 16)
    expected = {
        "status": "match",
        "counts": {"reachable": 3, "active_requirements": 5, "issues": 0},
        "issues": [],
    }
    assert closure.check_closure(*args) == expected
    assert closure.check_closure(*args) == expected
    assert args == original


def test_deep_transitive_chain_checks_the_last_declaration():
    # Exceed the usual Python recursion limit with just one row per distribution.
    depth = 1_100
    installed = [distribution(f"node-{i}", requires_dist=[f"node-{i + 1}"]) for i in range(depth)]
    assert closure.check_closure("node-0", [], default_environment(), installed) == {
        "status": "drift",
        "counts": {"reachable": depth, "active_requirements": depth, "issues": 1},
        "issues": [{"package": f"node-{depth - 1}", "kind": "missing_requirement"}],
    }
