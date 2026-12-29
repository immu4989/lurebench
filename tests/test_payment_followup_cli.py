"""Offline payment-followup CLI contracts using synthetic aggregate evidence."""

import json
import re
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurebench import cli, payment_followup

EXPECTED = "--expected-sha256"
BEFORE = "--before-cells-sha256"
AFTER = "--after-cells-sha256"
LIMIT = 64 * 1024
UNKNOWN = {"baseline": "unknown", "candidate": "unknown", "label": "fraud"}
KNOWN = {"baseline": "referred", "candidate": "not_referred", "label": "fraud"}


def _changes(after):
    rows = [
        dict(before=UNKNOWN, after=after, selected=True, payments=1, usd_cents=71),
        dict(before=KNOWN, after=KNOWN, selected=False, payments=2, usd_cents=90),
    ]
    data = {"schema": "lure-payment-changes-v1", "budget": 1, "changes": rows}
    return json.dumps(data).encode() + b"\r\n"


def _cells_pin(*rows):
    # Independently pin the approved canonical exports, not fields from the report.
    data = {"schema": "lure-payment-cells-v1", "cells": rows}
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    return sha256(encoded).hexdigest()


EXAMPLE = _changes(KNOWN)
BEFORE_PIN = _cells_pin(
    dict(KNOWN, payments=2, usd_cents=90),
    dict(UNKNOWN, payments=1, usd_cents=71),
)
AFTER_PIN = _cells_pin(dict(KNOWN, payments=3, usd_cents=161))
PINS = {EXPECTED: sha256(EXAMPLE).hexdigest(), BEFORE: BEFORE_PIN, AFTER: AFTER_PIN}


def _flags(raw=EXAMPLE, before=BEFORE_PIN, after=AFTER_PIN):
    return EXPECTED, sha256(raw).hexdigest(), BEFORE, before, AFTER, after


@pytest.fixture
def changes(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_changes.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *args, expected=0):
    try:
        status = cli.main(["payment-followup", *map(str, args)])
    except SystemExit as exc:
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    for stream in (out, err):
        assert "PRIVATE_" not in stream and "Traceback" not in stream
        for arg in args:
            if isinstance(arg, Path):
                assert str(arg.parent) not in stream
    if expected == 2:
        assert not out and err.strip()
        assert not re.search(r"[a-fA-F0-9]{32}", err)
        return
    assert not err
    return json.loads(out)


def test_only_report_with_verified_cells_pins_is_printed(changes, capsys):
    result = _run(capsys, changes, *_flags())
    assert result == payment_followup.payment_followup(json.loads(EXAMPLE))
    assert result["before_cells_sha256"] == BEFORE_PIN
    assert result["after_cells_sha256"] == AFTER_PIN
    assert PINS[EXPECTED] not in json.dumps(result)
    assert changes.read_bytes() == EXAMPLE


def test_unchanged_with_equal_cells_pins_and_equals_syntax_succeeds(changes, capsys):
    raw = _changes(UNKNOWN)
    changes.write_bytes(raw)
    result = _run(
        capsys, changes, f"{AFTER}={BEFORE_PIN}", f"{EXPECTED}={sha256(raw).hexdigest()}",
        f"{BEFORE}={BEFORE_PIN}",
    )
    assert result["before_cells_sha256"] == result["after_cells_sha256"] == BEFORE_PIN
    assert result["unchanged"] == 1


@pytest.mark.parametrize(
    "before,after", [(AFTER_PIN, AFTER_PIN), (BEFORE_PIN, BEFORE_PIN), (AFTER_PIN, BEFORE_PIN)]
)
def test_each_cells_pin_is_bound_to_its_own_side(changes, capsys, before, after):
    _run(capsys, changes, *_flags(before=before, after=after), expected=2)


def test_digest_binds_exact_bytes_before_analysis(changes, capsys, monkeypatch):
    changes.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    analyze = Mock()
    monkeypatch.setattr(payment_followup, "payment_followup", analyze)
    _run(capsys, changes, *_flags(), expected=2)
    analyze.assert_not_called()


def test_rechecks_bytes_after_analysis_before_printing(changes, capsys, monkeypatch):
    analyze = payment_followup.payment_followup
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # Same length and parsed contents.

    def change_source(data):
        result = analyze(data)
        changes.write_bytes(changed)
        return result

    monkeypatch.setattr(payment_followup, "payment_followup", change_source)
    _run(capsys, changes, *_flags(), expected=2)
    assert changes.read_bytes() == changed


def test_exact_byte_limit_and_one_extra_byte_with_matching_digests(changes, capsys):
    raw = EXAMPLE.ljust(LIMIT)
    changes.write_bytes(raw)
    _run(capsys, changes, *_flags(raw))
    changes.write_bytes(raw + b" ")
    _run(capsys, changes, *_flags(raw + b" "), expected=2)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"PRIVATE_invalid\xff",
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b"{}",
        EXAMPLE.replace(b'"budget":', b'"budget": 0, "budget":'),
        EXAMPLE.replace(b'"label":', b'"label": "benign", "lab\\u0065l":', 1),
        EXAMPLE.replace(b'"usd_cents": 71', b'"usd_cents": NaN'),
        b'{"PRIVATE_field":"PRIVATE_value",' + EXAMPLE[1:],
        EXAMPLE.replace(b'"before":', b'"id":"0123456789abcdef0123456789abcdef","before":', 1),
    ],
)
def test_invalid_private_input_fails_even_with_matching_digest(changes, capsys, raw):
    changes.write_bytes(raw)
    _run(capsys, changes, *_flags(raw), expected=2)


def test_analysis_errors_do_not_leak_evidence_or_print_partial_report(changes, capsys, monkeypatch):
    def reject(data):
        raise ValueError(f"PRIVATE_details {changes} {PINS[EXPECTED]}")

    monkeypatch.setattr(payment_followup, "payment_followup", reject)
    _run(capsys, changes, *_flags(), expected=2)


def test_missing_directory_and_symlinks_at_any_level_fail_privately(changes, capsys):
    base = changes.parent
    link = base / "PRIVATE_link.json"
    link.symlink_to(changes)
    nested = base / "PRIVATE_nested"
    nested.mkdir()
    (nested / changes.name).write_bytes(EXAMPLE)
    alias = base / "PRIVATE_alias"
    alias.symlink_to(base, target_is_directory=True)
    for path in (
        base / "PRIVATE_missing",
        nested,
        link,
        alias / changes.name,
        alias / nested.name / changes.name,
    ):
        _run(capsys, path, *_flags(), expected=2)


@pytest.mark.parametrize("flag,pin", PINS.items())
def test_pins_are_mandatory_unique_unabbreviated_and_lowercase(changes, capsys, flag, pin):
    others = [f"{key}={value}" for key, value in PINS.items() if key != flag]
    for invalid in (
        (),
        (flag,),
        (flag, ""),
        (flag, "PRIVATE_bad_pin"),
        (flag, pin.upper()),
        (flag, pin + "\n"),
        (flag.removesuffix("256"), pin),
        (flag, pin, f"{flag}={pin}"),
        (f"{flag}={'0' * 64}", flag, pin),
    ):
        _run(capsys, changes, *others, *invalid, expected=2)


def test_unexpected_arguments_are_private_and_never_write_files(changes, capsys):
    output = changes.with_name("PRIVATE_output.json")
    _run(capsys, *_flags(), expected=2)
    for extra in (
        (output,),
        ("--PRIVATE_unknown", "PRIVATE_value"),
        ("--hel",),
        ("-hh",),
        ("--changes-out", output),
        ("--review-budget", "1"),
        ("--missed-change", "0"),
    ):
        _run(capsys, changes, *_flags(), *extra, expected=2)
    assert not output.exists()
    assert changes.read_bytes() == EXAMPLE


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_lists_all_pins_and_is_standalone_only(changes, capsys, flag):
    with pytest.raises(SystemExit) as exc:
        cli.main(["payment-followup", flag])
    assert exc.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "CHANGES.json" in out
    assert all(option in out for option in PINS)
    _run(capsys, flag, changes, *_flags(), expected=2)
    _run(capsys, changes, *_flags(), flag, expected=2)
    _run(capsys, flag, flag, expected=2)
