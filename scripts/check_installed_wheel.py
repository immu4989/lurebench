"""Compare a fresh, unimported installation with a separately approved wheel.

Run the trusted reviewer with -B -I -S. Requires trusted, quiescent storage
and a reviewed source checkout. No target code, metadata paths or entry points
are executed. Installer-generated state is not an authority for expected bytes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import stat
import sys
import zlib
from pathlib import Path
from zipfile import BadZipFile

_spec = importlib.util.spec_from_file_location(
    "wheel_integrity", Path(__file__).with_name("check_wheel_integrity.py"),
)
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

INSTALLER_FILES = {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json", "uv_cache.json"}
LIMITATIONS = [
    "caller_supplied_pin_and_reviewed_checkout_not_publisher_authentication",
    "only_declared_package_metadata_and_shared_data_trees",
    "installer_generated_state_and_console_wrappers_not_verified",
    "fresh_installation_without_bytecode_on_trusted_quiescent_storage",
    "not_import_resolution_dependency_verification_or_execution_approval",
]


def _directory(directory, *, required=True):
    try:
        mode = directory.lstat().st_mode
    except FileNotFoundError:
        if not required:
            return False
        raise
    if not stat.S_ISDIR(mode):
        raise ValueError("unsafe installation directory")
    return True


def _layout(report, members, site, prefix):
    """Only map this gate's two packages, never general wheel layout rules."""
    _directory(site)
    package = report["package"]
    stem = package + "-" + report["version"]
    info = stem + ".dist-info"
    shared = stem + ".data/data/share/lurescope/"
    trees = {site / package: {}, site / info: {}}
    for name, evidence in members.items():
        if package == "lurescope" and name.startswith(shared):
            if prefix is None:
                raise ValueError("a data installation prefix is required")
            base, relative = Path(prefix) / "share" / package, name[len(shared):]
            if base == site / package:
                raise ValueError("shared data and package roots must be distinct")
        else:
            top, relative = name.split("/", 1)
            if top not in (package, info):
                raise ValueError("unmapped wheel member")
            base = site / top
        if not relative or relative in trees.setdefault(base, {}):
            raise ValueError("ambiguous installation path")
        trees[base][relative] = evidence
    if len(trees) > 2:
        _directory(Path(prefix))
        _directory(Path(prefix) / "share", required=False)
    if not trees[site / package]:
        raise ValueError("wheel has no import payload")
    return trees, site / info


def _matches(path, expected, size):
    length, digest = expected
    if size != length:
        return False
    with path.open("rb") as stream:
        payload = stream.read(length + 1)
    observed = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
    return len(payload) == length and observed == digest


def _observe(trees, info):
    observed = {}
    remaining = gate.MAX_MEMBERS * 3
    for base, expected in trees.items():
        directories = set()
        for relative in expected:
            for parent in Path(relative).parents:
                directories.add(parent.as_posix())
                if len(directories) > gate.MAX_MEMBERS:
                    raise ValueError("excessive directory count")
        pending = [base] if _directory(base, required=False) else []
        while pending:
            directory = pending.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    remaining -= 1
                    if remaining < 0:
                        raise ValueError("installation exceeds inspection limits")
                    path = Path(entry.path)
                    name = path.relative_to(base).as_posix()
                    item = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(item.st_mode):
                        if name in directories:
                            pending.append(path)
                        elif name in expected or directory == info and name in INSTALLER_FILES:
                            raise ValueError("expected a regular file")
                        else:
                            # Do not enumerate unrelated subtrees or open their contents.
                            observed[path] = "unexpected"
                        continue
                    if not stat.S_ISREG(item.st_mode):
                        raise ValueError("nonregular installation entry")
                    if directory == info and name in INSTALLER_FILES:
                        observed[path] = "installer"
                    elif name in expected:
                        observed[path] = ("matched" if _matches(path, expected[name], item.st_size)
                                          else "changed")
                    else:
                        observed[path] = "unexpected"
        for name in expected:
            observed.setdefault(base / name, "missing")
    observed.setdefault(info / "RECORD", "missing")
    return observed


def check_installation(wheel, root, package, *, site_packages, expected_sha256, data_root=None):
    if not isinstance(expected_sha256, str):
        raise ValueError("a separate wheel pin is required")
    result = {
        "schema": "lure-installed-wheel-v1", "package": package,
        "authenticated": False, "matches": False, "status": "wheel_pin_mismatch",
        "counts": {"matched": 0, "changed": 0, "missing": 0, "unexpected": 0},
        "limitations": list(LIMITATIONS),
    }
    try:
        report, members = gate.verified_members(
            Path(wheel), Path(root), package, expected_sha256=expected_sha256,
        )
    except gate.WheelPinMismatch:
        return result
    site = Path(site_packages)
    first = _observe(*_layout(report, members, site, data_root))
    if first != _observe(*_layout(report, members, site, data_root)):
        raise ValueError("installation changed during inspection")
    counts = {key: sum(state == key for state in first.values()) for key in result["counts"]}
    matches = not (counts["changed"] or counts["missing"] or counts["unexpected"])
    return {**result, "counts": counts, "matches": matches, "wheel_sha256": report["wheel_sha256"],
            "status": "match" if matches else "drift"}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid comparison arguments")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise ValueError("duplicate comparison argument")
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for option in ("wheel", "root", "site-packages", "data-root"):
        parser.add_argument("--" + option, action=_Once, required=option != "data-root", type=Path)
    parser.add_argument("--package", action=_Once, required=True,
                        choices=("lurebench", "lurescope"))
    parser.add_argument("--expected-sha256", action=_Once, required=True)
    try:
        result = check_installation(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError,
            BadZipFile, RuntimeError, EOFError, zlib.error):
        print("Installed wheel check failed; review approved inputs and layout.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["matches"] else 1


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
