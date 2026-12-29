"""Local private pilot follow-ups and reviews; no replacement or stdout."""

import os
import stat
import tempfile
from pathlib import Path

from .local_io import read_regular_file

_MAX_FOLLOWUP_BYTES = 4096


def _private_path(name: str) -> tuple[Path, tuple[int, int]]:
    path = Path(name)
    if (os.name != "posix" or not name.isprintable() or ":" in name or "\\" in name
            or name.startswith("//") or not name.endswith(".json") or path.suffix != ".json"
            or ".." in path.parts):
        raise ValueError("expected a local JSON path")
    path = path.absolute()
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("expected a private local directory")
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or stat.S_IMODE(directory.st_mode) != 0o700:
        raise ValueError("expected a private local directory")
    return path, (directory.st_dev, directory.st_ino)


def _file_identity(info: os.stat_result) -> tuple:
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("expected a private single-link file")
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


def _read_private(name: str, *, maximum: int, label: str) -> bytes:
    path, parent = _private_path(name)
    before = _file_identity(path.lstat())
    # The bounded reader checks the open descriptor against its own path
    # snapshots. Retain the stricter private profile across that entire read.
    raw = read_regular_file(path, maximum=maximum, private=True)
    if _private_path(name) != (path, parent) or _file_identity(path.lstat()) != before:
        raise ValueError(f"private {label} mismatch")
    return raw


def _publish_private(name: str, raw: bytes, *, maximum: int, label: str) -> None:
    """Publish only a complete file under a trusted, quiescent parent."""
    path, parent = _private_path(name)
    if not 0 < len(raw) <= maximum or os.path.lexists(path):
        raise ValueError(f"expected a new {label} file")
    with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
        os.fchmod(staged.fileno(), 0o600)
        if staged.write(raw) != len(raw):
            raise OSError(f"incomplete {label}")
        staged.flush()
        os.fsync(staged.fileno())
        source = _file_identity(os.fstat(staged.fileno()))
        if (_private_path(name) != (path, parent) or source[4] != len(raw)
                or _file_identity(Path(staged.name).lstat()) != source):
            raise ValueError(f"private {label} staging changed")
        os.link(staged.name, path)
    # Do not unlink on late failure: a different file could now occupy path.
    if _private_path(name) != (path, parent) or _file_identity(path.lstat())[:2] != source[:2]:
        raise ValueError(f"private {label} destination changed")
    if _read_private(name, maximum=maximum, label=label) != raw:
        raise ValueError(f"private {label} mismatch")


def verify_followup(name: str, expected: bytes) -> None:
    """Check the exact independently recomputed bytes and private file profile."""
    if _read_private(name, maximum=_MAX_FOLLOWUP_BYTES, label="follow-up") != expected:
        raise ValueError("private follow-up mismatch")


def publish_followup(name: str, raw: bytes) -> None:
    """Publish a new private coordinator follow-up."""
    _publish_private(name, raw, maximum=_MAX_FOLLOWUP_BYTES, label="follow-up")


def read_review(name: str) -> bytes:
    """Read a bounded private review without changing or decoding its bytes."""
    from .pilot_review import MAX_REVIEW_BYTES

    return _read_private(name, maximum=MAX_REVIEW_BYTES, label="review")


def read_intake(name: str) -> bytes:
    """Read a register supplied by the independent intake desk."""
    from .pilot_review import MAX_INTAKE_BYTES

    return _read_private(name, maximum=MAX_INTAKE_BYTES, label="intake")


def publish_review(name: str, raw: bytes) -> None:
    """Publish a new private single-file review."""
    from .pilot_review import MAX_REVIEW_BYTES

    _publish_private(name, raw, maximum=MAX_REVIEW_BYTES, label="review")
