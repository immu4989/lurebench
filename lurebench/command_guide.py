"""Offline command discovery. Listing a command never invokes it."""

from __future__ import annotations

import argparse
import json
import re
import sys
from textwrap import fill

TOOL = "lurebench"


class Catalog:
    """Capture summaries at registration, without using argparse internals."""

    def __init__(self, parser: argparse.ArgumentParser):
        self._commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
        self._help: dict[str, str] = {}

    def __contains__(self, name: str) -> bool:
        return name in self._help

    def add_parser(self, name: str, **kwargs):
        self._help[name] = kwargs["help"]
        return self._commands.add_parser(name, **kwargs)

    def run(self, args) -> int:
        from .command_catalog import describe

        def entries():
            for name, summary in self._help.items():
                group, keywords = describe(name)
                yield name, group, summary, keywords

        return show(entries(), args.find, args.json)


def show(entries, query: str | None, as_json: bool) -> int:
    terms = []
    if query is not None:
        if re.fullmatch(r"[a-zA-Z0-9 -]{1,100}", query):
            terms = query.lower().replace("-", " ").split()
        if not terms:
            print("Invalid search. Use words, numbers, spaces or hyphens (max 100).",
                  file=sys.stderr)
            return 2
    matches = []
    for name, group, summary, keywords in entries:
        corpus = " ".join((name, group, summary, keywords)).lower().replace("-", " ")
        if all(term in corpus for term in terms):
            matches.append({"name": name, "group": group, "summary": summary})
    matches.sort(key=lambda row: (row["group"], row["name"]))
    if as_json:
        print(json.dumps({"schema": "lure-command-guide-v1", "tool": TOOL,
                          "commands": matches}, sort_keys=True))
    elif not matches:
        print(f"No matches. Try fewer words or run {TOOL} commands.")
    else:
        print(f"Use {TOOL} COMMAND --help for options. Listing commands does not run them.")
        previous = None
        for row in matches:
            if row["group"] != previous:
                previous = row["group"]
                print(f"\n{previous}")
            name = row["name"]
            indent = " " * 28
            if len(name) > 24:
                print(f"  {name}")
                prefix = indent
            else:
                prefix = f"  {name:24}  "
            print(fill(row["summary"], width=80, initial_indent=prefix,
                       subsequent_indent=indent, break_on_hyphens=False))
    return 0 if matches else 1
