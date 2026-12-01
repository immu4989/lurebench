"""Install one trusted local wheel and retain isolated portability diagnostics.

Build/install may need build tooling; the child check itself is offline and
stdlib-only. This is a local/CI verification driver, not an untrusted-wheel sandbox.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def run(package: str, wheels: Path, output: Path) -> int:
    if package not in {"lurebench", "lurescope"}:
        raise ValueError("unknown package")
    candidates = sorted(wheels.glob("*.whl"))
    if len(candidates) != 1 or not candidates[0].name.startswith(package + "-"):
        raise ValueError("wheel directory must contain exactly the requested wheel")
    wheel = candidates[0].resolve(strict=True)
    output = output.absolute()
    if output.parent.is_symlink():
        raise ValueError("output parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    installed = output / "installed"
    environment = dict(os.environ)
    for key in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP"):
        environment.pop(key, None)
    integrity_script = Path(__file__).with_name("check_wheel_integrity.py").resolve()
    integrity = subprocess.run(
        [sys.executable, "-I", "-S", str(integrity_script), str(wheel), "--package", package],
        cwd=output, env=environment, capture_output=True, timeout=120, check=False,
    )
    (output / "wheel-integrity.json").write_bytes(integrity.stdout)
    (output / "wheel-integrity.stderr.txt").write_bytes(integrity.stderr)
    if integrity.returncode:
        return 1
    # Deliberately no dependencies, index, editable installation or checkout CWD.
    install = subprocess.run(
        ["uv", "pip", "install", "--python", sys.executable, "--no-index", "--no-deps",
         "--target", str(installed), str(wheel)],
        cwd=output, capture_output=True, timeout=120, check=False,
    )
    (output / "install.stdout.txt").write_bytes(install.stdout)
    (output / "install.stderr.txt").write_bytes(install.stderr)
    if install.returncode:
        return 1
    script = Path(__file__).with_name("check_installed_portable.py").resolve()
    probe = subprocess.run(
        [sys.executable, "-I", "-S", str(script), "--package", package,
         "--installed-root", str(installed)],
        cwd=output, env=environment, capture_output=True, timeout=120, check=False,
    )
    (output / "report.json").write_bytes(probe.stdout)
    (output / "check.stderr.txt").write_bytes(probe.stderr)
    return 0 if probe.returncode == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, choices=("lurebench", "lurescope"))
    parser.add_argument("--wheel-dir", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        return run(args.package, args.wheel_dir, args.out)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("portable driver failed: " + type(exc).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
