"""Evaluate declared dependency chains in retained pip inspect metadata only.

No target code, URLs, entry points or paths are accessed. This is a consistency
check for an already admitted inventory, not a resolver or an artifact audit.
"""

from __future__ import annotations

from collections import deque

from packaging.markers import Value, Variable, default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

MAX_REQUIREMENTS = 50_000
MAX_EVALUATIONS = 250_000


def _text(value, limit=4096):
    if (type(value) is not str or not 1 <= len(value) <= limit
            or not value.isprintable() or not value.strip()):
        raise ValueError("expected bounded dependency text")
    return value


def _name(value):
    return canonicalize_name(_text(value, 200), validate=True)


def _rows(value, maximum):
    if type(value) is not list or len(value) > maximum:
        raise ValueError("expected bounded metadata list")
    return value


def _extras(values):
    names = [_name(value) for value in values]
    if len(names) != len(set(names)):
        raise ValueError("ambiguous extras")
    return set(names)


def _ordinary(specifiers):
    if any(spec.operator == "===" for spec in specifiers):
        raise ValueError("arbitrary equality requires review")
    return specifiers


def _check_marker(marker):
    # packaging 26.3 may evaluate the right variable as literal text if
    # both operands are variables. Inspect the pinned parser's tree, not a
    # regex over marker text (which could also match quoted literals).
    pending = [marker._markers]
    while pending:
        term = pending.pop()
        if isinstance(term, list):
            pending.extend(term)
        elif isinstance(term, tuple):
            left, op, right = term
            if op.value == "===" or not (
                (isinstance(left, Variable) and isinstance(right, Value))
                or (isinstance(right, Variable) and isinstance(left, Value))
            ):
                raise ValueError("unsupported marker comparison")
        elif term not in ("and", "or"):
            raise ValueError("unexpected marker syntax")


def _requirement(value):
    requirement = Requirement(_text(value))
    if requirement.url is not None or len(requirement.extras) > 256:
        raise ValueError("expected a bounded registry requirement")
    if requirement.marker is not None:
        _check_marker(requirement.marker)
    return (_name(requirement.name), _ordinary(requirement.specifier),
            _extras(requirement.extras), requirement.marker)


def _inventory(installed, environment, issues):
    python = Version(environment["python_full_version"])
    nodes = {}
    remaining = MAX_REQUIREMENTS
    for entry in _rows(installed, 10_000):
        metadata = entry["metadata"]
        name = _name(metadata["name"])
        if name in nodes:
            raise ValueError("repeated distribution")
        version = Version(_text(metadata["version"], 100))
        if "requires_python" in metadata:
            spec = _ordinary(SpecifierSet(_text(metadata["requires_python"], 1024)))
            if not spec.contains(python, prereleases=True):
                issues.add((name, "python_mismatch"))
        provided = _extras(_rows(metadata.get("provides_extra", []), 256))
        rows = _rows(metadata.get("requires_dist", []), min(2048, remaining))
        remaining -= len(rows)
        requirements = [_requirement(row) for row in rows]
        # Validate even inactive and unreachable declarations. Metadata has
        # a singular extra context; lock-only marker variables are unavailable.
        for _, _, _, marker in requirements:
            if marker is not None:
                marker.evaluate(environment={**environment, "extra": ""}, context="metadata")
        nodes[name] = (version, provided, requirements)
    return nodes


def _check(root, extras, environment, installed):
    if (type(environment) is not dict or set(environment) != set(default_environment())
            or any(type(v) is not str for v in environment.values())):
        raise ValueError("expected complete marker environment")
    root = _name(root)
    issues = set()
    nodes = _inventory(installed, environment, issues)
    pending = deque()
    reached = set()
    contexts = set()
    active = set()

    def request(name, requested):
        provided = nodes[name][1]
        if requested - provided:
            issues.add((name, "missing_extra"))
        reached.add(name)
        for extra in ("", *sorted(requested & provided)):
            if (name, extra) not in contexts:
                contexts.add((name, extra))
                pending.append((name, extra))

    if root in nodes:
        request(root, _extras(extras))
    else:
        issues.add((root, "missing_root"))

    # A later path through a cycle can activate a new extra on a visited
    # distribution. Process each (name, extra) once and each active clause
    # once, even if several contexts enable it. Bound the cross-product.
    remaining = MAX_EVALUATIONS
    while pending:
        source, extra = pending.popleft()
        requirements = nodes[source][2]
        remaining -= len(requirements)
        if remaining < 0:
            raise ValueError("dependency evaluation limit exceeded")
        context = {**environment, "extra": extra}
        for index, (target, spec, requested, marker) in enumerate(requirements):
            if (source, index) in active:
                continue
            if marker is not None and not marker.evaluate(environment=context, context="metadata"):
                continue
            active.add((source, index))
            if target not in nodes:
                issues.add((source, "missing_requirement"))
                continue
            if not spec.contains(nodes[target][0], prereleases=True):
                issues.add((source, "version_mismatch"))
            request(target, requested)

    issues.update((name, "unreachable") for name in nodes.keys() - reached)
    return {
        "status": "drift" if issues else "match",
        "counts": {"reachable": len(reached), "active_requirements": len(active),
                   "issues": len(issues)},
        "issues": [{"package": name, "kind": kind} for name, kind in sorted(issues)],
    }


def check_closure(root, extras, environment, installed):
    """Check a previously validated profile. Do not echo supplied declarations."""
    try:
        return _check(root, extras, environment, installed)
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError,
            AttributeError, IndexError, AssertionError):
        raise ValueError("unsupported installed dependency metadata") from None
