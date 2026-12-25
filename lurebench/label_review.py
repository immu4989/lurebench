"""Portable private replay of a retained label sensitivity or rate report.

The caller selects the calculation. Neither report nor manifest supplies paths,
commands or a trusted profile. All eight files must stay private.
"""
from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from . import label_rates, label_sensitivity
from .label_evidence import MAX_EVIDENCE_BYTES
from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .trials import MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES

SCHEMA = "lurebench-label-review-bundle-v1"
MAX_MANIFEST_BYTES = 16 * 1024
SOURCE_LIMITS = {
    "dataset.jsonl": MAX_DATASET_BYTES,
    "baseline-plan.json": MAX_PLAN_BYTES,
    "baseline-outcomes.json": MAX_OUTCOMES_BYTES,
    "candidate-plan.json": MAX_PLAN_BYTES,
    "candidate-outcomes.json": MAX_OUTCOMES_BYTES,
    "evidence.json": MAX_EVIDENCE_BYTES,
}
FILES = (*SOURCE_LIMITS, "report.json")
LIMITATIONS = (
    "contains_raw_messages_labels_identifiers_metadata_and_review_evidence_keep_private",
    "not_anonymized_redacted_encrypted_or_safe_for_label_withheld_evaluator_handoff",
    "hashes_and_replay_do_not_authenticate_origin_execution_or_reviewer_independence",
    "consistently_rewritten_evidence_can_pass",
    "finite_marginal_sensitivity_not_joint_or_population_inference",
    "not_adjudication_model_rerun_or_deployment_approval",
    "trusted_quiescent_filesystem_not_atomic_capture_or_crash_transaction",
    "private_mode_bits_are_not_a_full_acl_transport_or_disclosure_risk_assessment",
)


def _report_limit(kind: str) -> int:
    if type(kind) is not str or kind not in ("sensitivity", "rates"):
        raise ValueError("choose sensitivity or rates explicitly")
    return (label_rates if kind == "rates" else label_sensitivity).MAX_REPORT_BYTES


def _sources(paths, kind, *, private=False):
    limits = (*SOURCE_LIMITS.values(), _report_limit(kind))
    return {
        name: read_regular_file(Path(path), maximum=limit, private=private,
                                allow_empty=name == "report.json", label="label review input")
        for name, path, limit in zip(FILES, paths, limits, strict=True)
    }


def _manifest(raw, kind):
    return _json_bytes({
        "schema": SCHEMA, "kind": kind, "contains_private_source": True,
        "files": {name: {"bytes": len(raw[name]), "sha256": _sha(raw[name])} for name in FILES},
        "limitations": list(LIMITATIONS),
    })


def _reconstruct(raw, kind):
    # Replay only the six captured sources. Never parse a supplied report as
    # an instruction, or silently replace its bytes with a fresh calculation.
    compare = (label_rates.compare_label_rates if kind == "rates"
               else label_sensitivity.compare_label_sensitivity)
    with tempfile.TemporaryDirectory(prefix="lure-label-review-") as temporary:
        paths = [Path(temporary) / name for name in SOURCE_LIMITS]
        for path in paths:
            _write_new(path, raw[path.name])
        expected = compare(*paths)
    reference = expected["reference_report"] if kind == "rates" else expected
    analysis = reference["analysis"]
    return {
        "records": analysis["records"],
        "trials_per_record": analysis["trials_per_record"],
        "report_matches": raw["report.json"] == _json_bytes(expected),
    }


def _directory(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.parent.is_symlink():
        raise ValueError("label review requires a non-symlink directory")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ValueError("label review directory must not grant group or world access")
    missing = {*FILES, "manifest.json"}
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in missing:
                raise ValueError("unexpected label review directory entry")
            missing.remove(entry.name)
    if missing:
        raise ValueError("label review requires all eight fixed files")


def _capture(root, kind):
    _directory(root)
    raw = _sources((root / name for name in FILES), kind, private=True)
    supplied = read_regular_file(root / "manifest.json", maximum=MAX_MANIFEST_BYTES,
                                 private=True, allow_empty=True, label="label review manifest")
    _directory(root)
    return raw, supplied


def verify_label_review(bundle, *, kind):
    """Read a relocated private bundle, returning byte agreement, not authentication."""
    _report_limit(kind)
    root = Path(bundle)
    raw, supplied = _capture(root, kind)
    replay = _reconstruct(raw, kind)
    manifest_matches = supplied == _manifest(raw, kind)
    if _capture(root, kind) != (raw, supplied):
        raise ValueError("label review bundle changed during verification")
    return {
        "schema": "lurebench-label-review-verification-v1", "kind": kind,
        "matches_replay": manifest_matches and replay["report_matches"],
        "manifest_matches": manifest_matches, **replay,
        "manifest_sha256": _sha(supplied), "report_sha256": _sha(raw["report.json"]),
        "limitations": list(LIMITATIONS),
    }


def export_label_review(dataset, baseline_plan, baseline_outcomes, candidate_plan,
                        candidate_outcomes, evidence, report, output, *, kind,
                        include_private_source=False):
    """Export an exact private source snapshot; never overwrite or repair evidence."""
    if include_private_source is not True:
        raise ValueError("acknowledge inclusion of private labeled sources and reviewer evidence")
    paths = (dataset, baseline_plan, baseline_outcomes, candidate_plan,
             candidate_outcomes, evidence, report)
    raw = _sources(paths, kind)
    replay = _reconstruct(raw, kind)
    if not replay["report_matches"]:
        raise ValueError("supplied label report does not exactly reproduce")
    if _sources(paths, kind) != raw:
        raise ValueError("label review inputs changed during export")
    manifest = _manifest(raw, kind)
    root = Path(output)
    if root.parent.is_symlink():
        raise ValueError("label review output parent must not be a symlink")
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name in FILES:
        _write_new(root / name, raw[name])
    _write_new(root / "manifest.json", manifest)
    # Consistency alone is insufficient here: the verified directory must also
    # commit to the specific bytes captured above, not another consistent study.
    verified = verify_label_review(root, kind=kind)
    if not verified["matches_replay"] or verified["manifest_sha256"] != _sha(manifest):
        raise ValueError("exported label review does not reproduce the captured study")
    return {
        "schema": "lurebench-label-review-export-v1", "kind": kind, "matches_replay": True,
        "files": len(FILES) + 1, "bytes": sum(map(len, raw.values())) + len(manifest),
        "records": replay["records"], "trials_per_record": replay["trials_per_record"],
        "manifest_sha256": verified["manifest_sha256"], "limitations": list(LIMITATIONS),
    }
