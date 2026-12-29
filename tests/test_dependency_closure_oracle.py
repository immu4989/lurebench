"""Cross-check closure against whole-graph saturation of small synthetic cycles."""

import importlib.util
from pathlib import Path
from random import Random
from typing import NamedTuple

import pytest
from packaging.markers import default_environment

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/dependency_closure.py"
SPEC = importlib.util.spec_from_file_location("dependency_closure", SCRIPT)
closure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(closure)

EXTRAS = ("blue", "red")


class Edge(NamedTuple):
    target: str
    extras: tuple[str, ...] = ()
    guard: str = ""
    minimum: int = 1
    python: int = 0

    def requirement(self):
        extras = f"[{','.join(self.extras)}]" if self.extras else ""
        guards = []
        if self.guard:
            guards.append(f'extra == "{self.guard}"')
        if self.python:
            guards.append(f'python_version >= "3.{self.python}"')
        marker = "; " + " and ".join(guards) if guards else ""
        return f"{self.target}{extras}>={self.minimum}{marker}"


class Package(NamedTuple):
    edges: list[Edge]
    version: int
    python: int

    def entry(self, name):
        return {
            "metadata": {
                "metadata_version": "2.4",
                "name": name,
                "version": str(self.version),
                "requires_python": f">=3.{self.python}",
                "provides_extra": list(EXTRAS),
                "requires_dist": [edge.requirement() for edge in self.edges],
            }
        }


def _graph(seed):
    rng = Random(seed)
    names = ["root", "hub", "leaf", "side", "tail", "end"][: rng.randint(3, 6)]
    rng.shuffle(names)
    graph = {}
    for name in names:
        edges = [
            Edge(
                target=rng.choice([*names, "missing"]),
                extras=rng.choice([(), ("blue",), ("red",), EXTRAS, ("other",)]),
                guard=rng.choice(["", "", *EXTRAS]),
                minimum=rng.randint(1, 2),
                python=rng.choice([0, 0, 12, 13]),
            )
            for _ in range(rng.randrange(4))
        ]
        graph[name] = Package(edges, rng.randint(1, 2), rng.choice([11, 11, 12]))

    # A return edge enables a new root extra. The two identical clauses must
    # count twice, even when several contexts activate each of them.
    graph["root"].edges.extend([Edge("hub"), Edge("hub"), Edge("leaf", ("blue",), "red")])
    graph["hub"].edges.append(Edge("root", ("red",)))
    graph["leaf"].edges.append(Edge("hub", ("blue",), "blue"))
    if rng.randrange(8) == 0:
        del graph["root"]
    return graph, sorted(rng.sample(EXTRAS, rng.randrange(3)))


def _oracle(graph, extras, minor):
    # Rescan every declaration in parallel until no package gains a context.
    # The empty guard denotes the base context; never deduplicate list items.
    contexts = set()
    issues = set()
    if "root" in graph:
        contexts = {("root", extra) for extra in ("", *extras)}
    else:
        issues.add(("root", "missing_root"))
    while True:
        active = [
            (source, edge)
            for source, package in graph.items()
            for edge in package.edges
            if (source, edge.guard) in contexts and minor >= edge.python
        ]
        requested = {
            (edge.target, extra)
            for _, edge in active
            if edge.target in graph
            for extra in ("", *edge.extras)
            if extra == "" or extra in EXTRAS
        }
        if requested <= contexts:
            break
        contexts |= requested

    reached = {name for name, _ in contexts}
    issues.update((name, "unreachable") for name in graph.keys() - reached)
    for name, package in graph.items():
        if minor < package.python:
            issues.add((name, "python_mismatch"))
    for source, edge in active:
        if edge.target not in graph:
            issues.add((source, "missing_requirement"))
            continue
        if graph[edge.target].version < edge.minimum:
            issues.add((source, "version_mismatch"))
        if set(edge.extras) - set(EXTRAS):
            issues.add((edge.target, "missing_extra"))
    return {
        "status": "drift" if issues else "match",
        "counts": {
            "reachable": len(reached),
            "active_requirements": len(active),
            "issues": len(issues),
        },
        "issues": [{"package": name, "kind": kind} for name, kind in sorted(issues)],
    }


@pytest.mark.parametrize("seed", range(32))
@pytest.mark.parametrize("minor", [11, 13])
def test_seeded_cycles_match_fixed_point(seed, minor):
    graph, extras = _graph(seed)
    environment = default_environment()
    environment.update(
        python_version=f"3.{minor}",
        python_full_version=f"3.{minor}.1",
        implementation_version=f"3.{minor}.1",
    )
    installed = [package.entry(name) for name, package in graph.items()]
    expected = _oracle(graph, extras, minor)
    assert closure.check_closure("root", extras, environment, installed) == expected
