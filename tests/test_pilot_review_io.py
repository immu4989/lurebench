"""Synthetic byte-level checks; review schema and pins belong to replay."""

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from lurebench import pilot_followup_io as io

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private pilot files require POSIX")

LIMIT = 4_194_304
RAW = b'{"sample":"synthetic"}\n'


@pytest.fixture
def review(tmp_path):
    directory = tmp_path.resolve() / "private"
    directory.mkdir(mode=0o700)
    return directory / "review.json"


def _save(path, raw=RAW):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)


def test_review_limit_exact_bytes_and_read_only_replay(review):
    raw = b'"' + b"x" * (LIMIT - 3) + b'"\n'
    io.publish_review(str(review), raw)
    assert list(review.parent.iterdir()) == [review]
    before = review.lstat()
    assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
    assert before.st_nlink == 1 and review.read_bytes() == raw
    assert io.read_review(str(review)) == raw
    after = review.lstat()
    assert (after.st_ino, after.st_ctime_ns) == (before.st_ino, before.st_ctime_ns)


@pytest.mark.parametrize("size", [0, LIMIT + 1])
def test_review_rejects_invalid_size_on_write_and_read(review, size):
    raw = b"x" * size
    with pytest.raises(ValueError):
        io.publish_review(str(review), raw)
    assert not list(review.parent.iterdir())
    _save(review, raw)
    with pytest.raises(ValueError):
        io.read_review(str(review))


def test_followup_limit_is_still_4096(review):
    raw = b"x" * 4096
    io.publish_followup(str(review), raw)
    io.verify_followup(str(review), raw)
    other = str(review.with_name("other.json"))
    with pytest.raises(ValueError):
        io.publish_followup(other, raw + b"x")
    io.publish_review(other, raw + b"x")
    with pytest.raises(ValueError):
        io.verify_followup(other, raw + b"x")


def test_followup_does_not_load_review_module(review):
    check = """
import sys
from lurebench.pilot_followup_io import publish_followup, verify_followup
publish_followup(sys.argv[1], b"{}")
verify_followup(sys.argv[1], b"{}")
assert "lurebench.pilot_review" not in sys.modules
"""
    subprocess.run(
        [sys.executable, "-B", "-E", "-S", "-c", check, str(review)],
        cwd=Path(__file__).resolve().parents[1], check=True, timeout=15,
    )


@pytest.mark.parametrize("name", ["review.JSON", "bad:name.json", "../private/review.json"])
def test_rejects_unsafe_spelling_for_both_operations(review, name):
    path = review.parent / name
    with pytest.raises(ValueError):
        io.publish_review(str(path), RAW)
    _save(path)
    with pytest.raises(ValueError):
        io.read_review(str(path))


@pytest.mark.parametrize("mode", [0o750, 0o1700])
def test_parent_must_be_exactly_0700(review, mode):
    review.parent.chmod(mode)
    with pytest.raises(ValueError):
        io.publish_review(str(review), RAW)
    _save(review)
    with pytest.raises(ValueError):
        io.read_review(str(review))


def test_rejects_symlinked_parent(review):
    alias = review.parent.with_name("alias")
    alias.symlink_to(review.parent, target_is_directory=True)
    name = str(alias / review.name)
    with pytest.raises(ValueError):
        io.publish_review(name, RAW)
    _save(review)
    with pytest.raises(ValueError):
        io.read_review(name)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory", "executable", "shared"])
def test_read_requires_single_link_0600_regular_file(review, kind):
    if kind == "directory":
        review.mkdir()
    elif kind == "symlink":
        target = review.with_name("target.json")
        _save(target)
        review.symlink_to(target)
    else:
        _save(review)
        if kind == "hardlink":
            review.with_name("alias.json").hardlink_to(review)
        else:
            review.chmod(0o700 if kind == "executable" else 0o640)
    with pytest.raises(ValueError):
        io.read_review(str(review))


def test_missing_review_is_not_created(review):
    with pytest.raises(FileNotFoundError):
        io.read_review(str(review))
    assert not list(review.parent.iterdir())


def test_publish_never_replaces_even_identical_bytes(review):
    _save(review)
    before = review.lstat()
    with pytest.raises(ValueError):
        io.publish_review(str(review), RAW)
    assert review.lstat().st_ino == before.st_ino and review.read_bytes() == RAW


def test_destination_appearing_during_staging_wins(review, monkeypatch):
    link = os.link

    def competing_link(source, destination):
        _save(review, b"other")
        link(source, destination)

    monkeypatch.setattr(os, "link", competing_link)
    with pytest.raises(FileExistsError):
        io.publish_review(str(review), RAW)
    assert list(review.parent.iterdir()) == [review]
    assert review.read_bytes() == b"other"


@pytest.mark.parametrize("change", ["replace", "parent", "alias"])
def test_read_rechecks_private_profile_even_for_identical_content(review, monkeypatch, change):
    _save(review)
    read = io.read_regular_file

    def changed(path, **kwargs):
        raw = read(path, **kwargs)
        other = review.with_name("other.json")
        if change == "replace":
            _save(other)
            other.replace(review)
        elif change == "parent":
            review.parent.chmod(0o750)
        else:
            other.hardlink_to(review)
        return raw

    monkeypatch.setattr(io, "read_regular_file", changed)
    with pytest.raises(ValueError):
        io.read_review(str(review))


def test_publish_checks_bytes_after_link_without_unlinking_on_failure(review, monkeypatch):
    monkeypatch.setattr(io, "read_regular_file", lambda *args, **kwargs: b"different")
    with pytest.raises(ValueError):
        io.publish_review(str(review), RAW)
    assert review.read_bytes() == RAW
