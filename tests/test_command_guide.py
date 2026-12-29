"""Public CLI contracts for LureBench's offline command index."""

import argparse
import json
from itertools import groupby
from operator import itemgetter

import pytest

from lurebench import cli


def _run(capsys, *args, expected=0):
    try:
        status = cli.main(list(args))
    except SystemExit as exc:  # argparse help and parse errors
        status = exc.code
    out, err = capsys.readouterr()
    assert status == expected, (out, err)
    if expected == 2:
        assert not out
        assert err.strip() and "Traceback" not in err
        return err
    assert not err
    return out


def _rows(output):
    data = json.loads(output)
    rows = data["commands"]
    assert data == {"schema": "lure-command-guide-v1", "tool": "lurebench", "commands": rows}
    assert isinstance(rows, list)
    for row in rows:
        assert set(row) == {"name", "group", "summary"}
        assert all(isinstance(value, str) and value.strip() for value in row.values())
    assert rows == sorted(rows, key=itemgetter("group", "name"))
    assert len({row["name"] for row in rows}) == len(rows)
    return rows


def _command_names(parser):
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return sub.choices.keys()


def test_root_help_introduces_search_before_the_command_list(capsys):
    parser = cli.build_parser()
    help_text = _run(capsys, "--help")
    assert help_text == parser.format_help()
    intro, example, listing = help_text.partition("commands --find")
    assert example
    names = _command_names(parser)
    assert ",".join(names) not in intro  # argparse's default usage lists every command
    assert all(name in listing for name in names)
    guide_help = _run(capsys, "commands", "--help")
    assert "--find" in guide_help and "--json" in guide_help


def test_json_indexes_every_top_level_command_once(capsys):
    output = _run(capsys, "commands", "--json")
    assert output == _run(capsys, "commands", "--json")
    names = {row["name"] for row in _rows(output)}
    assert "commands" in names
    assert names == _command_names(cli.build_parser())


def test_pilot_commands_are_listed_together_in_order(capsys):
    rows = _rows(_run(capsys, "commands", "--find", "pilot", "--json"))
    assert [row["name"] for row in rows] == [
        "pilot-comparison", "pilot-replication", "pilot-review",
    ]
    assert all(row["group"] == "Receipts and conformance" for row in rows)


@pytest.mark.parametrize("flags", [(), ("--find", "ReFeRrAl")])
def test_plain_text_groups_all_and_only_matching_commands(capsys, flags):
    raw = _run(capsys, "commands", *flags, "--json")
    rows = _rows(raw)
    output = _run(capsys, "commands", *flags)
    assert output == _run(capsys, "commands", *flags)
    assert "--help" in output and "\x1b" not in output
    assert "ReFeRrAl" not in output + raw
    # Ignore column padding and wrapping, including names on their own line.
    text = " " + " ".join(output.split()) + " "
    catalog = _rows(_run(capsys, "commands", "--json")) if flags else rows
    for row in catalog:
        entry = " ".join((row["name"] + " " + row["summary"]).split())
        assert text.count(f" {entry} ") == int(row in rows), entry
    for group, members in groupby(rows, key=itemgetter("group")):
        entries = [f"{row['name']} {row['summary']}" for row in members]
        block = " ".join([group, *entries])
        assert " ".join(block.split()) in text, group


@pytest.mark.parametrize(
    ("query", "name"),
    [
        ("audit missed fraud", "audit-bound"),
        ("calibration", "calibrate"),
        ("LureIdentity", "identity-compose"),
        ("LureRevoke", "revocation-eval"),
        ("baseline benchmark", "eval"),
        ("compare predictions", "compare-cached"),
        ("audit queue", "audit-bound"),
        ("disputed labels", "compare-label-sensitivity"),
        ("false alarms", "compare-label-rates"),
        ("referral", "referral-shift"),
        ("payment dollars", "payment-exposure"),
        ("payment review budget", "payment-exposure"),
        ("payment burden", "payment-exposure"),
        ("payment partial", "payment-followup"),
        ("pilot missing", "pilot-replication"),
        ("pilot followup", "pilot-replication"),
        ("late returns", "pilot-replication"),
        ("pilot revisions", "pilot-comparison"),
        ("pilot review", "pilot-review"),
        ("pilot intake", "pilot-review"),
        ("intake register", "pilot-review"),
        ("private single-file handoff", "pilot-review"),
        ("replay pilot addendum", "pilot-review"),
        ("offline", "commands"),
        ("publish", "publish"),
        ("serve", "permit-serve"),
        ("v2", "assemble-core-v2"),
    ],
)
def test_find_includes_visible_matches_and_task_synonyms(capsys, query, name):
    catalog = _rows(_run(capsys, "commands", "--json"))
    matches = _rows(_run(capsys, "commands", "--find", query, "--json"))
    assert name in {row["name"] for row in matches}
    assert all(row in catalog for row in matches)
    for row in catalog:
        visible = " ".join(row.values()).lower()
        if all(term in visible for term in query.split()):
            assert row in matches


def test_find_intersects_case_insensitive_substrings_across_fields(capsys):
    def find(query):
        output = _run(capsys, "commands", "--json", "--find", query)
        return {row["name"] for row in _rows(output)}

    # Group (routing), summary (population), and hidden synonym (missed).
    expected = find("outin") & find("opulatio") & find("isse")
    assert "audit-bound" in expected
    assert find("IsSe-OUTin  OpULatio") == expected


def test_find_counts_spaces_toward_the_limit(capsys):
    query = "audit" + " " * 90 + "bound"
    matches = _rows(_run(capsys, "commands", "--find", query, "--json"))
    assert "audit-bound" in {row["name"] for row in matches}
    error = _run(capsys, "commands", "--find", query + " ", expected=2)
    assert "audit" not in error.lower()


def test_no_matches_reports_status_without_echoing_input(capsys):
    query = "audit Canary731994"
    text = _run(capsys, "commands", "--find", query, expected=1)
    output = _run(capsys, "commands", "--find", query, "--json", expected=1)
    assert "no match" in text.lower()
    assert "canary" not in (text + output).lower()
    assert _rows(output) == []


@pytest.mark.parametrize(
    "flags",
    [
        ("--find",),
        ("--find", ""),
        ("--find", "   "),
        ("--find", " - - "),
        ("--find", "Canary\twords"),
        ("--find", "Canary\n"),
        ("--find", "Canary_name"),
        ("--find", "Canaryé"),
        ("--find", "Canary０"),
        ("--find", "/tmp/Canary.txt", "--json"),
        ("--find", "Canary", "extraCanary"),
        ("--find", "Canary", "--find", "Canary"),
        ("--find=Canary", "--find", "secondCanary"),
        ("--json", "--json"),
        ("--help", "--jso"),
        ("-hh",),
        ("-hh", "--fin", "Canary"),
        ("--help", "--help"),
        ("--json", "-h"),
        ("--fin", "Canary"),
        ("--js",),
        ("--Canary=/tmp/Canary.txt",),
        ("--json=Canary",),
    ],
)
def test_invalid_options_are_rejected_without_disclosing_input(capsys, flags):
    error = _run(capsys, "commands", *flags, expected=2)
    assert "canary" not in error.lower()
    assert "/tmp/" not in error
