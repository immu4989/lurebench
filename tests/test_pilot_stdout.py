"""A failed pilot report write must not become success or leak an exception."""

import os
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pytest
import test_pilot_comparison_cli as comparison
import test_pilot_replication_cli as replication

from lurebench import cli


@pytest.fixture(params=["replication", "addendum", "comparison"])
def pilot_args(request, tmp_path, capsysbinary):
    root = tmp_path.resolve()
    if request.param == "comparison":
        files = comparison._files(root)
        return [comparison.COMMAND, *map(str, comparison._args(files, attempts=[]))]

    plan = root / "PRIVATE_plan.json"
    plan.write_bytes(replication._raw(replication.PLAN))
    args = replication._args(plan)
    if request.param == "addendum":
        cutoff = root / "PRIVATE_cutoff.json"
        cutoff.write_bytes(replication._run(capsysbinary, *args))
        late = replication._attempt(plan, 1, "run_failed")
        args.extend(["--cutoff", str(cutoff), replication._pin(cutoff),
                     "--supplement", str(late), replication._pin(late)])
    return [replication.COMMAND, *args]


def _assert_private_failure(status, err):
    assert status == 2
    # A validation error would also exit 2, but would never exercise stdout.
    assert err.splitlines() == [b"! Cannot write pilot summary."]


@pytest.mark.parametrize("failure", ["absent", "closed", "write", "short", "flush"])
def test_failed_stdout_is_private(pilot_args, failure, monkeypatch, capsysbinary):
    class Output(StringIO):
        def write(self, value):
            if failure == "write":
                raise BrokenPipeError("PRIVATE write")
            if failure == "short":
                return len(value) - 1
            return super().write(value)

        def flush(self):
            if failure == "flush":
                raise OSError("PRIVATE flush")
            super().flush()

    output = Output()
    if failure == "closed":
        output.close()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", None if failure == "absent" else output)
        status = cli.main(pilot_args)
    _assert_private_failure(status, capsysbinary.readouterr().err)


@pytest.mark.parametrize("flags", [(), ("-u",)], ids=["buffered", "unbuffered"])
def test_broken_pipe_does_not_retry_output_at_shutdown(pilot_args, flags):
    # Close the reader *before* starting Python. A small buffered write can
    # succeed, then fail during interpreter shutdown with exit code 120.
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as pipe:
        result = subprocess.run(
            [sys.executable, "-B", *flags, "-m", "lurebench.cli", *pilot_args],
            cwd=Path(__file__).resolve().parents[1],
            stdout=pipe, stderr=subprocess.PIPE, timeout=30,
        )
    _assert_private_failure(result.returncode, result.stderr)
