"""Replay two private synthetic label reviews offline, without models or providers.

Choose a NEW directory in a trusted, quiescent parent. Keep both bundles and
demo.json private. For a separate byte-only transfer check with an independently
retained digest, see LureScope's docs/REVIEW_TRANSFER.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

# Direct script execution must use this source tree, even in an unpacked sdist.
if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lurebench import label_rates, label_sensitivity  # noqa: E402
from lurebench.label_review import (  # noqa: E402
    MAX_MANIFEST_BYTES,
    SOURCE_LIMITS,
    export_label_review,
    verify_label_review,
)
from lurebench.local_io import read_regular_file  # noqa: E402
from lurebench.predictions import _json_bytes, _write_new  # noqa: E402
from scripts import run_label_rates_demo, run_label_sensitivity_demo  # noqa: E402


def _copy_bundle(
    source: Path, destination: Path, *, kind: str, change_report: bool = False,
) -> None:
    """Create independent private files, with the manifest last, never replacing entries."""
    producer = label_rates if kind == "rates" else label_sensitivity
    limits = {**SOURCE_LIMITS, "report.json": producer.MAX_REPORT_BYTES,
              "manifest.json": MAX_MANIFEST_BYTES}
    destination.mkdir(mode=0o700)
    for name, limit in limits.items():
        raw = read_regular_file(source / name, maximum=limit, private=True)
        if change_report and name == "report.json":
            raw += b" "  # Same JSON value, different bytes; leave the manifest alone.
        _write_new(destination / name, raw)


def _export_fixtures(output: Path) -> dict:
    receipts = {}
    with TemporaryDirectory(prefix="label-review-fixtures-") as temporary:
        for kind, make_fixture in (("sensitivity", run_label_sensitivity_demo.run),
                                   ("rates", run_label_rates_demo.run)):
            source = Path(temporary) / f"{kind}-source"
            fixture = make_fixture(source)
            paths = [source / fixture["sources"][name] for name in label_sensitivity.SOURCE_NAMES]
            staged = Path(temporary) / kind
            receipts[kind] = export_label_review(
                *paths, source / fixture["report"], staged, kind=kind, include_private_source=True,
            )
            _copy_bundle(staged, output / kind, kind=kind)
    return receipts


def run(output: Path) -> dict:
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700)

    # Both the original fixtures and the first exports are gone before replay.
    receipts = _export_fixtures(output)
    bundles = {}
    for kind, receipt in receipts.items():
        bundle = output / kind
        replay = verify_label_review(bundle, kind=kind)
        if (not replay["matches_replay"]
                or replay["manifest_sha256"] != receipt["manifest_sha256"]):
            raise ValueError("relocated label review did not reproduce the export")

        with TemporaryDirectory(prefix="label-review-mismatch-") as temporary:
            changed = Path(temporary) / kind
            _copy_bundle(bundle, changed, kind=kind, change_report=True)
            mismatch = verify_label_review(changed, kind=kind)
        if mismatch["matches_replay"] or mismatch["report_matches"] or mismatch["manifest_matches"]:
            raise ValueError("changed report did not invalidate both replay and manifest")

        bundles[kind] = {
            "bundle": kind, "files": receipt["files"], "matches_replay": True,
            "copy_mismatch_detected": True,
        }

    summary = {
        "schema": "lurebench-label-review-demo-v1", "synthetic": True,
        "provider_calls": 0, "matches_replay": True, "bundles": bundles,
        "message": (
            "Both relocated bundles replayed after the original fixtures were removed. "
            "Adding one space to each disposable report copy preserved its JSON value "
            "but broke both exact report replay and the manifest binding."
        ),
        "warning": (
            "Keep labeled sources and review evidence private. Replay does not authenticate "
            "origin, execution or reviewer independence and is not deployment approval."
        ),
    }
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


class _PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        super().error("invalid label review demo arguments; see --help")


def main(argv=None) -> int:
    parser = _PrivateParser(
        prog="run_label_review_demo.py", description=__doc__, allow_abbrev=False,
    )
    parser.add_argument("--out", required=True, type=Path, action="append",
                        help="new private demo directory")
    args = parser.parse_args(argv)
    if len(args.out) != 1:
        parser.error("duplicate output")
    try:
        summary = run(args.out[0])
    except (OSError, ValueError, RuntimeError):
        parser.exit(2, "label review demo rejected; existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
