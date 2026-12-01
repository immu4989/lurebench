"""Check the repositories' unsigned pure-Python wheel profile, without installation.

This is local build-output validation, not authentication, malware detection or
a sandbox for hostile ZIP input. Source comparison remains a separate gate.
"""

from __future__ import annotations

import argparse
import base64
import configparser
import csv
import hashlib
import io
import json
import re
import stat
import tomllib
import zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_MEMBERS = 10000


def _path(name: str) -> None:
    parts = name.split("/")
    if (
        not name
        or len(name) > 1024
        or "\\" in name
        or any(ord(c) < 32 or ord(c) == 127 for c in name)
        or any(p in {"", ".", ".."} or ":" in p or p.endswith((" ", ".")) for p in parts)
    ):
        raise ValueError("noncanonical wheel member path")
    for part in parts:
        stem = part.split(".", 1)[0].upper()
        if stem in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(COM|LPT)[1-9]", stem):
            raise ValueError("reserved wheel member path")
    if (
        set(parts) & {"__pycache__", ".git", ".venv"}
        or parts[-1] in {".env", ".netrc", ".pypirc"}
        or parts[-1].startswith(".env.")
        or Path(name).suffix.lower() in {".pyc", ".pyo", ".pth", ".so", ".pyd", ".dll"}
    ):
        raise ValueError("transient, startup-hook or native-code wheel member")


def _headers(raw: bytes, expected: dict[str, str]) -> None:
    message = BytesParser(policy=policy.compat32).parsebytes(raw)
    if message.defects:
        raise ValueError("malformed wheel metadata")
    for key, value in expected.items():
        if message.get_all(key, []) != [value]:
            raise ValueError("wheel metadata does not match expected " + key)


def _entry_points(raw: bytes, project: dict) -> None:
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str
    try:
        parser.read_string(raw.decode("utf-8"))
    except (UnicodeError, configparser.Error) as exc:
        raise ValueError("invalid entry points") from exc
    expected = {}
    for key, group in (("scripts", "console_scripts"), ("gui-scripts", "gui_scripts")):
        if project.get(key):
            expected[group] = project[key]
    for group, entries in project.get("entry-points", {}).items():
        if group in expected:
            raise ValueError("ambiguous project entry points")
        expected[group] = entries
    actual = {section: dict(parser.items(section)) for section in parser.sections()}
    if parser.defaults() or actual != expected:
        raise ValueError("wheel entry points differ from project")


def verify(wheel: Path, root: Path, package: str) -> dict:
    if package not in {"lurebench", "lurescope"}:
        raise ValueError("unsupported project")
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    version = project["version"]
    if (
        project["name"] != package
        or not isinstance(version, str)
        or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version)
    ):
        raise ValueError("project does not match stable-release profile")
    prefix = f"{package}-{version}"
    if wheel.name != prefix + "-py3-none-any.whl":
        raise ValueError("wheel filename does not match project/profile")
    if not stat.S_ISREG(wheel.stat().st_mode):
        raise ValueError("wheel must be a regular file")
    with wheel.open("rb") as stream:
        raw = stream.read(MAX_ARCHIVE_BYTES + 1)
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ValueError("wheel exceeds archive byte limit")
    info_root = prefix + ".dist-info/"
    record = info_root + "RECORD"
    expected_info = {
        info_root + name
        for name in (
            "METADATA",
            "WHEEL",
            "RECORD",
            "entry_points.txt",
            "top_level.txt",
            "licenses/LICENSE",
        )
    }
    metadata, digests, sizes, folded = {}, {}, {}, set()
    total = 0
    with ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        if not members or len(members) > MAX_MEMBERS:
            raise ValueError("wheel member count exceeds profile")
        for member in members:
            name = member.filename
            # ZipInfo truncates names at NUL. Reject that interpretation mismatch.
            if member.orig_filename != name:
                raise ValueError("noncanonical wheel member path")
            _path(name)
            if name in digests or name.casefold() in folded:
                raise ValueError("duplicate or case-colliding wheel paths")
            folded.add(name.casefold())
            mode = stat.S_IFMT(member.external_attr >> 16)
            if (
                member.is_dir()
                or mode not in {0, stat.S_IFREG}
                or member.flag_bits & 1
                or member.compress_type not in {ZIP_STORED, ZIP_DEFLATED}
            ):
                raise ValueError("unsupported wheel member type")
            if (
                member.file_size < 0
                or member.file_size > MAX_MEMBER_BYTES
                or total + member.file_size > MAX_TOTAL_BYTES
            ):
                raise ValueError("wheel exceeds expanded byte limits")
            total += member.file_size
            allowed_data = package == "lurescope" and name.startswith(
                prefix + ".data/data/share/lurescope/"
            )
            if not (name.startswith(package + "/") or name in expected_info or allowed_data):
                raise ValueError("unexpected wheel installation path")
            with archive.open(member) as stream:
                payload = stream.read(MAX_MEMBER_BYTES + 1)
            if len(payload) != member.file_size or len(payload) > MAX_MEMBER_BYTES:
                raise ValueError("wheel member length mismatch")
            if name.endswith(".py"):
                source = root / name
                if not name.startswith(package + "/") or not source.is_file():
                    raise ValueError("unexpected Python source in wheel")
                if source.read_bytes() != payload:
                    raise ValueError("wheel Python source differs from checkout")
            digests[name] = (
                base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
            )
            sizes[name] = len(payload)
            if name in expected_info:
                metadata[name] = payload
    for name in digests:
        parts = name.split("/")
        if any("/".join(parts[:i]).casefold() in folded for i in range(1, len(parts))):
            raise ValueError("wheel file conflicts with a parent directory")
    required = {info_root + n for n in ("METADATA", "WHEEL", "RECORD", "entry_points.txt")}
    if not required <= metadata.keys():
        raise ValueError("wheel lacks required metadata")
    _headers(
        metadata[info_root + "METADATA"],
        {
            "Name": package,
            "Version": version,
            "Requires-Python": project["requires-python"],
        },
    )
    _headers(
        metadata[info_root + "WHEEL"],
        {
            "Wheel-Version": "1.0",
            "Root-Is-Purelib": "true",
            "Tag": "py3-none-any",
        },
    )
    _entry_points(metadata[info_root + "entry_points.txt"], project)
    if info_root + "top_level.txt" in metadata:
        if metadata[info_root + "top_level.txt"].decode("utf-8").splitlines() != [package]:
            raise ValueError("unexpected top-level import declaration")
    seen = set()
    try:
        rows = csv.reader(io.StringIO(metadata[record].decode("utf-8"), newline=""), strict=True)
        for row in rows:
            if len(row) != 3 or row[0] in seen or row[0] not in digests:
                raise ValueError("invalid, duplicate or unexpected RECORD entry")
            name, digest, size = row
            seen.add(name)
            if name == record:
                if digest or size:
                    raise ValueError("RECORD must not hash itself")
            elif digest != "sha256=" + digests[name] or size != str(sizes[name]):
                raise ValueError("RECORD hash or size mismatch")
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("invalid RECORD CSV") from exc
    if seen != digests.keys():
        raise ValueError("RECORD does not cover every wheel member")
    return {
        "format": "lure-wheel-integrity-v1",
        "package": package,
        "version": version,
        "wheel_sha256": hashlib.sha256(raw).hexdigest(),
        "members": len(digests),
        "expanded_bytes": total,
        "profile": "unsigned-py3-none-any-sha256",
        "authenticated": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--package", required=True, choices=("lurebench", "lurescope"))
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    try:
        report = verify(args.wheel, args.root, args.package)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        BadZipFile,
        RuntimeError,
        EOFError,
        zlib.error,
    ) as exc:
        parser.exit(1, "wheel integrity check failed: " + type(exc).__name__ + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
