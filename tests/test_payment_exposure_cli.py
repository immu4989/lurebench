"""Offline CLI contracts for aggregate, synthetic payment cells only."""

import json
import re
from hashlib import sha256
from itertools import product
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurebench import cli, payment_exposure

PIN = "--expected-sha256"
LIMIT = 16 * 1024
SYNTHETIC_ID = "0123456789abcdef" * 2
CELL = {
    "baseline": "referred",
    "candidate": "not_referred",
    "label": "fraud",
    "payments": 2,
    "usd_cents": 71,
}


def _table(*rows):
    return json.dumps({"schema": "lure-payment-cells-v1", "cells": rows}).encode() + b"\r\n"


EXAMPLE = _table(CELL)
DIGEST = sha256(EXAMPLE).hexdigest()


@pytest.fixture
def cells(tmp_path):
    path = tmp_path.resolve() / "PRIVATE_cells.json"
    path.write_bytes(EXAMPLE)
    return path


def _run(capsys, *args, expected=0):
    try:
        status = cli.main(["payment-exposure", *map(str, args)])
    except SystemExit as exc:  # argparse can reject invalid arguments before dispatch.
        assert expected == 2
        status = exc.code
    assert status == expected
    out, err = capsys.readouterr()
    for stream in (out, err):
        assert "PRIVATE_" not in stream and "Traceback" not in stream
        assert not re.search(r"[a-fA-F0-9]{32}", stream)  # No payment IDs or SHA-256 pins.
        for arg in args:
            if isinstance(arg, Path):
                assert str(arg.parent) not in stream
    if expected == 2:
        assert not out and err.strip()
        return
    assert not err
    return json.loads(out)


@pytest.mark.parametrize("flags", [(), (PIN, DIGEST), (f"{PIN}={DIGEST}",)])
def test_more_missed_fraud_is_success_and_only_the_report_is_printed(cells, capsys, flags):
    report = _run(capsys, cells, *flags)
    assert report == payment_exposure.payment_exposure(json.loads(EXAMPLE))
    assert report["change"]["missed_fraud"] == {
        "payments": {"low": 2, "high": 2},
        "usd_cents": {"low": 71, "high": 71},
    }
    assert cells.read_bytes() == EXAMPLE


def test_indeterminate_comparison_is_success(cells, capsys):
    unknown = dict(CELL, baseline="unknown", candidate="unknown", label="unresolved")
    cells.write_bytes(_table(unknown, dict(CELL, payments=1, usd_cents=20)))
    report = _run(capsys, cells)
    assert report["unresolved"] == {"payments": 2, "usd_cents": 71}
    assert report["change"]["missed_fraud"] == {
        "payments": {"low": -1, "high": 3},
        "usd_cents": {"low": -51, "high": 91},
    }


def test_all_27_cells_fit_at_exact_byte_limit_but_one_extra_byte_fails(cells, capsys):
    decisions = ("unknown", "referred", "not_referred")
    labels = ("fraud", "unresolved", "benign")
    rows = [
        dict(CELL, baseline=b, candidate=c, label=label)
        for b, c, label in product(decisions, decisions, labels)
    ]
    raw = _table(*rows).ljust(LIMIT)
    assert len(raw) == LIMIT
    cells.write_bytes(raw)
    report = _run(capsys, cells, PIN, sha256(raw).hexdigest())
    assert report["total"] == {"payments": 54, "usd_cents": 1917}
    oversized = raw + b" "
    cells.write_bytes(oversized)
    _run(capsys, cells, expected=2)
    _run(capsys, cells, PIN, sha256(oversized).hexdigest(), expected=2)


def test_pin_covers_exact_line_endings_before_analysis(cells, capsys, monkeypatch):
    cells.write_bytes(EXAMPLE.replace(b"\r\n", b"\n"))
    analyze = Mock()
    monkeypatch.setattr(payment_exposure, "payment_exposure", analyze)
    _run(capsys, cells, PIN, DIGEST, expected=2)
    analyze.assert_not_called()


def test_private_register_is_not_a_bench_input_even_with_matching_pin(cells, capsys):
    payment = dict(CELL, id=SYNTHETIC_ID)
    del payment["payments"]
    register = {"schema": "lurescope-payment-register-v1", "payments": [payment]}
    raw = json.dumps(register).encode()
    cells.write_bytes(raw)
    _run(capsys, cells, PIN, sha256(raw).hexdigest(), expected=2)
    assert cells.read_bytes() == raw


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"PRIVATE_invalid\xff",
        EXAMPLE.decode().encode("utf-16"),
        EXAMPLE + b"{}",
        EXAMPLE.replace(b'"cells":', b'"cells": [], "cells":'),
        EXAMPLE.replace(b'"label":', b'"label": "benign", "lab\\u0065l":'),
        EXAMPLE.replace(b'"usd_cents": 71', b'"usd_cents": NaN'),
        EXAMPLE.replace(b'"usd_cents": 71', b'"usd_cents": 1e999'),
        EXAMPLE.replace(b"cells-v1", b"cells-v2"),
        b'{"PRIVATE_field": "PRIVATE_value", ' + EXAMPLE[1:],
        _table(dict(CELL, id=SYNTHETIC_ID)),
        _table(dict(CELL, payments=True)),
        _table(dict(CELL, usd_cents=71.0)),
        _table(dict(CELL, usd_cents=1)),
        _table(dict(CELL, label="unknown")),
        _table(CELL, dict(CELL, payments=1)),
    ],
)
def test_invalid_cells_fail_privately_even_with_matching_pin(cells, capsys, raw):
    cells.write_bytes(raw)
    _run(capsys, cells, PIN, sha256(raw).hexdigest(), expected=2)


def test_excessive_json_structure_rejected_before_analysis(cells, capsys, monkeypatch):
    raw = json.dumps([0] * 1000).encode()
    assert len(raw) < LIMIT
    cells.write_bytes(raw)
    analyze = Mock()
    monkeypatch.setattr(payment_exposure, "payment_exposure", analyze)
    _run(capsys, cells, expected=2)
    analyze.assert_not_called()


def test_invalid_arguments_never_echo_values_or_write_files(cells, capsys):
    output = cells.parent / "PRIVATE_output.json"
    for args in (
        (PIN, DIGEST),
        (cells, PIN),
        (cells, PIN, ""),
        (cells, PIN, "PRIVATE_bad_pin"),
        (cells, PIN, DIGEST.upper()),
        (cells, PIN, DIGEST + "\n"),
        (cells, PIN, DIGEST, f"{PIN}={DIGEST}"),
        (cells, "--expected-sha", DIGEST),
        (cells, "--PRIVATE_unknown", SYNTHETIC_ID),
        (cells, PIN, DIGEST, output),
        (cells, "--cells-out", output),
    ):
        _run(capsys, *args, expected=2)
    assert not output.exists()
    assert cells.read_bytes() == EXAMPLE


def test_missing_directory_and_symlinks_in_any_component_fail_privately(cells, capsys):
    base = cells.parent
    link = base / "PRIVATE_link.json"
    link.symlink_to(cells)
    source = base / "PRIVATE_source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (source / cells.name).write_bytes(EXAMPLE)
    (nested / cells.name).write_bytes(EXAMPLE)
    alias = base / "PRIVATE_alias"
    alias.symlink_to(source, target_is_directory=True)
    for path in (
        base / "PRIVATE_missing",
        source,
        link,
        alias / cells.name,
        alias / nested.name / cells.name,
    ):
        _run(capsys, path, PIN, DIGEST, expected=2)


@pytest.mark.parametrize("flags", [(), (PIN, DIGEST)])
def test_rechecks_exact_bytes_before_printing(cells, capsys, monkeypatch, flags):
    analyze = payment_exposure.payment_exposure
    changed = EXAMPLE.replace(b" ", b"\t", 1)  # Same length and parsed cells.

    def change_source(data):
        report = analyze(data)
        cells.write_bytes(changed)
        return report

    monkeypatch.setattr(payment_exposure, "payment_exposure", change_source)
    _run(capsys, cells, *flags, expected=2)
    assert cells.read_bytes() == changed
