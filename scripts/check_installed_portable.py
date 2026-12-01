"""Narrow, offline installed-wheel checks on Linux, macOS and Windows.

Trusted local artifacts only. Not a sandbox or full-platform support declaration.
Run in a fresh interpreter outside the checkout with python -I -S.
"""

from __future__ import annotations

import argparse
import importlib
import json
import math
import platform
import sys
import tempfile
from pathlib import Path


def require_rejection(action):
    try:
        action()
    except ValueError:
        return
    raise ValueError("portable check accepted an invalid fixture")


def check_json(loads):
    value = {"message": "Résumé 東京 🔎", "nested": [None, True, 0, -0.5]}
    raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
    if loads(raw) != value:
        raise ValueError("portable JSON changed Unicode or scalar values")
    for invalid in (
        b'{"duplicate":1,"duplicate":2}', b'{"x":NaN}', b'{"x":1e999}',
        b'{"x":"\\ud800"}', b'{"x":"\xff"}', b"[" * 129 + b"0" + b"]" * 129,
    ):
        require_rejection(lambda invalid=invalid: loads(invalid))


def check_files(read, directory):
    source = directory / "résumé 東京.json"
    payload = b'{"message":"line one\\r\\nline two"}\r\n'
    source.write_bytes(payload)
    if read(source, maximum=len(payload)) != payload:
        raise ValueError("bounded intake changed exact bytes")
    require_rejection(lambda: read(source, maximum=len(payload) - 1))
    require_rejection(lambda: read(directory, maximum=100))
    source.write_bytes(b"")
    require_rejection(lambda: read(source, maximum=100))
    if read(source, maximum=1, allow_empty=True) != b"":
        raise ValueError("explicit empty intake changed bytes")


def _forbid_external_work(event, _args):
    if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.posix_spawn")):
        raise RuntimeError("portable check attempted external work")
    if event == "os.system":
        raise RuntimeError("portable check attempted external work")


def _origin_check(package, root):
    found = False
    for name, module in tuple(sys.modules.items()):
        if name == package or name.startswith(package + "."):
            found = True
            location = getattr(module, "__file__", None)
            if not location or not Path(location).resolve().is_relative_to(root):
                raise ValueError("package import escaped installed root")
    if not found:
        raise ValueError("portable check did not import its package")


def check(root, package):
    root = root.resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    if (Path.cwd().resolve().is_relative_to(checkout)
            or root.is_relative_to(checkout)):
        raise ValueError("run against an installed wheel outside the checkout")
    if not sys.flags.isolated or not sys.flags.no_site:
        raise ValueError("use python -I -S")
    if any(name in sys.modules for name in ("lurebench", "lurescope")):
        raise ValueError("fresh interpreter required")
    if not (root / package / "__init__.py").is_file():
        raise ValueError("installed package initializer is missing")
    sys.path.insert(0, str(root))
    sys.addaudithook(_forbid_external_work)
    package_module = importlib.import_module(package)
    local_io = importlib.import_module(package + ".local_io")
    if package == "lurebench":
        loads = importlib.import_module(package + ".receipts").loads_strict_json
    else:
        loads = importlib.import_module(package + ".json_limits").strict_json_loads
    checks = ["strict-json-unicode-and-rejections", "bounded-exact-byte-intake"]
    check_json(loads)
    with tempfile.TemporaryDirectory(prefix="lure-portable-") as temporary:
        directory = Path(temporary) / "spaces résumé 東京"
        directory.mkdir()
        check_files(local_io.read_regular_file, directory)
        if package == "lurebench":
            conformance = importlib.import_module(package + ".conformance")
            result = conformance.run_conformance_suite()
            if (result["summary"]["total"] != 33
                    or result["summary"]["failed"] != 0
                    or result["summary"]["passed"] != 33):
                raise ValueError("packaged semantic conformance did not pass all 33 vectors")
            report_file = directory / "conformance.json"
            conformance.write_report(report_file, result)
            before = report_file.read_bytes()
            try:
                conformance.write_report(report_file, result)
            except FileExistsError:
                pass
            else:
                raise ValueError("conformance output overwrote existing evidence")
            if report_file.read_bytes() != before:
                raise ValueError("overwrite rejection changed conformance evidence")
            conformance.validate_conformance_report(loads(before))
            calibration = importlib.import_module(package + ".calibration")
            for confidence in (0.95, 1e-20, 1e-300, math.ulp(0.0)):
                observed = calibration.clopper_pearson_upper(1, 2, confidence)
                if not math.isclose(observed, math.sqrt(confidence), rel_tol=1e-12):
                    raise ValueError("analytic binomial reference mismatch")
            cache_module = importlib.import_module(package + ".diskcache")
            cache_path = directory / "cache.json"
            cache = cache_module.JsonDiskCache(str(cache_path), flush_every=0)
            cache.set("unicode", {"message": "Résumé 東京"})
            cache.flush()
            restarted = cache_module.JsonDiskCache(str(cache_path), read_only=True)
            if restarted.get("unicode") != {"message": "Résumé 東京"}:
                raise ValueError("cache restart changed Unicode observations")
            checks += ["33-packaged-semantic-vectors", "conformance-no-overwrite",
                       "analytic-extreme-tail-bounds", "unicode-cache-restart"]
    _origin_check(package, root)
    return {
        "schema": "lure-portable-smoke-v1", "package": package,
        "package_version": package_module.__version__, "status": "pass",
        "python": platform.python_version(), "system": platform.system(),
        "machine": platform.machine(), "checks": checks,
        "limitations": [
            "trusted-local-wheel-not-a-sandbox",
            "finite-offline-checks-not-full-platform-support",
            "no-windows-acl-posix-permission-or-container-validation",
            "no-provider-detector-quality-or-agency-certification-claim",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-root", required=True, type=Path)
    parser.add_argument("--package", required=True, choices=("lurebench", "lurescope"))
    args = parser.parse_args(argv)
    try:
        result = check(args.installed_root, args.package)
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print("portable check failed: " + type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
