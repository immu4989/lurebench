"""Compare static root dependency declarations with pip inspect v1 metadata.

The project is the trusted expectation. No URLs, marker expressions, paths
or imports from the installed inventory are followed or evaluated.
"""

from __future__ import annotations

from collections import Counter

from packaging.markers import Marker
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

_MAX_ROWS = 512


def _text(value, limit=1024):
    if (type(value) is not str or not 1 <= len(value) <= limit
            or not value.isprintable() or not value.strip()):
        raise ValueError("expected bounded declaration text")
    return value


def _list(value):
    if type(value) is not list or len(value) > _MAX_ROWS:
        raise ValueError("expected bounded declaration list")
    return value


def _name(value):
    return canonicalize_name(_text(value, 200), validate=True)


def _requirement(text, *, source=False, extra=None):
    req = Requirement(_text(text))
    if req.url or (source and req.marker):
        raise ValueError("expected static registry requirements")
    # Both projects have marker-free source requirements. Build backends
    # add one extra condition to each optional dependency. Never reduce this
    # comparison to only the requirements active on the reviewer's machine.
    marker = Marker(f'extra == "{extra}"') if extra is not None else req.marker
    return (_name(req.name), tuple(sorted(_name(e) for e in req.extras)),
            req.specifier, str(marker) if marker else None)


def _python(metadata, key):
    return SpecifierSet(_text(metadata[key])) if key in metadata else None


def compare(project, metadata):
    """Check Python floor, declared extras and the full multiset, not provenance."""
    if metadata is None:
        return {"status": "missing", "checks": dict.fromkeys(
            ("requires_python", "provides_extra", "requires_dist"), False,
        )}
    optional = project.get("optional-dependencies", {})
    if project.get("dynamic") or type(optional) is not dict or len(optional) > 64:
        raise ValueError("expected a bounded static project")
    extras = {_name(name) for name in optional}
    if len(extras) != len(optional):
        raise ValueError("ambiguous optional dependency group")
    groups = [(None, _list(project.get("dependencies", [])))]
    groups.extend((_name(name), _list(rows)) for name, rows in optional.items())
    if sum(len(rows) for _, rows in groups) > _MAX_ROWS:
        raise ValueError("too many root requirements")
    expected = Counter(_requirement(row, source=True, extra=name)
                       for name, rows in groups for row in rows)
    declared = [_name(name) for name in _list(metadata.get("provides_extra", []))]
    found = Counter(_requirement(row) for row in _list(metadata.get("requires_dist", [])))
    checks = {
        "requires_python": _python(metadata, "requires_python") ==
                           _python(project, "requires-python"),
        "provides_extra": sorted(declared) == sorted(extras),
        "requires_dist": expected == found,
    }
    return {"status": "match" if all(checks.values()) else "drift", "checks": checks}
