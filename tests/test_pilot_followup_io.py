"""Private coordinator file boundaries, using only the public CLI and synthetic data."""

import json
import os
import re
import stat
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import pytest

WRITE = "--followup-out"
CHECK = "--verify-followup"


def _encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"


PLAN = _encode({
    "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
    "slots": 4, "target_seconds": 60,
})
PIN = sha256(PLAN).hexdigest()
ATTEMPT = _encode({
    "schema": "lure-pilot-attempt-v1", "plan_sha256": PIN, "slot": 2,
    "outcome": "verified", "elapsed_seconds": None, "manifest_sha256": "cd" * 32,
})
RETURN_PIN = sha256(ATTEMPT).hexdigest()
# A replay must fail on the path or metadata, not on mismatched content.
FOLLOWUP = _encode({
    "schema": "lure-pilot-followup-v1", "plan_sha256": PIN,
    "evidence_sha256": sha256(f"2:{RETURN_PIN}\n".encode()).hexdigest(),
    "missing_slots": [1, 3, 4], "untimed_verified_slots": [2],
})


def _save(path, raw=FOLLOWUP):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)


@pytest.mark.parametrize("change", ["mode", "alias", "parent", "same-bytes"])
def test_replay_rejects_metadata_changes_during_final_read(roster, monkeypatch, capsys, change):
    from lurebench import cli, pilot_followup_io

    args, path = roster
    _save(path)
    original = pilot_followup_io.read_regular_file
    reads = 0

    def mutate(target, **kwargs):
        nonlocal reads
        reads += 1
        if reads == 2:
            other = path.with_name("other.json")
            if change == "mode":
                path.chmod(0o700)
            elif change == "alias":
                other.hardlink_to(path)
            elif change == "parent":
                path.parent.chmod(0o1700)
            else:
                _save(other)
                other.replace(path)
        return original(target, **kwargs)

    monkeypatch.setattr(pilot_followup_io, "read_regular_file", mutate)
    assert cli.main(["pilot-replication", *map(str, args), CHECK, str(path)]) == 2
    assert reads == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err


def test_staging_rechecks_directory_before_linking(roster, monkeypatch, capsys):
    from lurebench import cli

    args, path = roster
    sync = os.fsync

    def changed(fd):
        sync(fd)
        path.parent.chmod(0o1700)

    monkeypatch.setattr(os, "fsync", changed)
    assert cli.main(["pilot-replication", *map(str, args), WRITE, str(path)]) == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err
    assert not list(path.parent.iterdir())


def _run(*args):
    # Bound the FIFO case even if the reader regresses to a blocking open.
    return subprocess.run(
        [sys.executable, "-B", "-E", "-S", "-m", "lurebench.cli", "pilot-replication", *args],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=15,
    )


@pytest.fixture
def roster(tmp_path):
    root = tmp_path.resolve()
    root.chmod(0o700)
    plan, attempt = root / "PRIVATE_plan.json", root / "PRIVATE_attempt.json"
    _save(plan, PLAN)
    _save(attempt, ATTEMPT)
    directory = root / "PRIVATE_coordinator"
    directory.mkdir(mode=0o700)
    args = [plan, "--expected-sha256", PIN, "--attempt", attempt, RETURN_PIN]
    return args, directory / "PRIVATE_followup.json"


@pytest.fixture
def summary(roster):
    args, path = roster
    saved = _run(*args)
    assert saved.returncode == 0 and not saved.stderr and saved.stdout.endswith(b"\n")
    reference = path.parent.parent / "PRIVATE_summary.json"
    _save(reference, saved.stdout)
    return reference


def _snapshot(root):
    # Never follow a link or open a special file while checking for side effects.
    result = {}
    for path in root.rglob("*"):
        info = path.lstat()
        data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        result[path] = info.st_ino, info.st_mode, info.st_nlink, info.st_mtime_ns, data
    return result


def _reject(args, *options):
    root = args[0].parent
    before = _snapshot(root)
    result = _run(*args, *options)
    assert result.returncode == 2 and result.stdout == b""
    err = result.stderr
    assert err.strip() and b"Traceback" not in err and b"PRIVATE_" not in err
    assert os.fsencode(root) not in err and not re.search(rb"[a-fA-F0-9]{32}", err)
    assert b"missing_slots" not in err and b"untimed_verified_slots" not in err
    assert b"[1,3,4]" not in err.replace(b" ", b"")
    assert _snapshot(root) == before


@pytest.fixture(params=[WRITE, CHECK])
def option(request):
    return request.param


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_private_modes_apply_only_to_followup_and_immediate_parent(roster, summary):
    args, path = roster
    args = [*args, "--verify", summary]
    sources = [arg for arg in args if isinstance(arg, Path)]
    for source in sources:
        source.chmod(0o644)
    saved = _run(*args, WRITE, path)
    assert saved.returncode == 0 and not saved.stderr and saved.stdout == summary.read_bytes()
    assert path.read_bytes() == FOLLOWUP
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_nlink == 1
    replay = _run(*args, CHECK, path)
    assert (replay.returncode, replay.stdout, replay.stderr) == (0, saved.stdout, b"")
    assert all(stat.S_IMODE(source.stat().st_mode) == 0o644 for source in sources)


@pytest.mark.parametrize("raw", [b"", b"PRIVATE_existing", FOLLOWUP],
                         ids=["empty", "unrelated", "identical"])
def test_creation_never_replaces_an_existing_file(roster, raw):
    args, path = roster
    _save(path, raw)
    _reject(args, WRITE, path)


def test_replay_never_creates_a_missing_file(roster):
    args, path = roster
    _reject(args, CHECK, path)


def test_missing_parent_is_not_created(roster, option):
    args, path = roster
    _reject(args, option, path.parent / "PRIVATE_missing" / path.name)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
@pytest.mark.parametrize("mode", [0o750, 0o701, 0o1700])
def test_parent_must_be_exactly_private(roster, option, mode):
    args, path = roster
    if option == CHECK:
        _save(path)
    path.parent.chmod(mode)
    _reject(args, option, path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o400, 0o700])
def test_replay_requires_exact_file_mode(roster, mode):
    args, path = roster
    _save(path)
    path.chmod(mode)
    _reject(args, CHECK, path)


@pytest.mark.parametrize("name", [
    "PRIVATE_list.JSON", "PRIVATE_list.txt", "PRIVATE_line\nbreak.json",
    "PRIVATE_remote:list.json", "PRIVATE_share\\list.json",
    "../PRIVATE_coordinator/PRIVATE_list.json",
])
def test_unsafe_spelling_of_otherwise_usable_path(roster, option, name):
    args, path = roster
    candidate = path.parent / name
    if option == CHECK:
        _save(candidate)
    _reject(args, option, candidate)


@pytest.mark.parametrize("level", ["parent", "ancestor"])
def test_linked_directory_anywhere_in_path(roster, option, level):
    args, path = roster
    if option == CHECK:
        _save(path)
    directory = path.parent if level == "parent" else path.parent.parent
    alias = path.parent.parent / "PRIVATE_alias"
    alias.symlink_to(directory, target_is_directory=True)
    _reject(args, option, alias / path.relative_to(directory))


@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_linked_leaf_with_matching_bytes(roster, option, link):
    args, path = roster
    target = path.with_name("PRIVATE_target.json")
    _save(target)
    if link == "symlink":
        path.symlink_to(target)
    else:
        path.hardlink_to(target)
    _reject(args, option, path)


def test_dangling_leaf_never_creates_its_target(roster, option):
    args, path = roster
    path.symlink_to(path.with_name("PRIVATE_missing.json"))
    _reject(args, option, path)


@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_nonregular_leaf(roster, option, kind):
    args, path = roster
    if kind == "directory":
        path.mkdir(mode=0o700)
    else:
        if not hasattr(os, "mkfifo"):
            pytest.skip("requires FIFO support")
        os.mkfifo(path, 0o600)
    _reject(args, option, path)


@pytest.mark.parametrize("source", ["plan", "attempt", "summary"])
def test_output_cannot_alias_a_source(roster, summary, source):
    args, _ = roster
    alias = summary.with_name(f"PRIVATE_{source}.json")
    _reject(args, "--verify", summary, WRITE, alias)


def test_failed_summary_verification_never_creates_followup(roster, summary):
    args, path = roster
    summary.write_bytes(summary.read_bytes().removesuffix(b"\n") + b"\r\n")
    _reject(args, WRITE, path, "--verify", summary)
