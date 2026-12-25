"""Private, self-contained source replay for one operational-group comparison.

No archive extraction, embedded code execution, upload, model calls or privacy
transformation. The bundle contains the entire raw labeled dataset. Only an
approved reviewer and approved transport may receive it.
"""
from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from .local_io import read_regular_file
from .predictions import MAX_DATASET_BYTES, _json_bytes, _sha, _write_new
from .trial_slice_comparison import MAX_REPORT_BYTES, compare_trial_slices
from .trials import MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES

SCHEMA = "lurebench-trial-review-bundle-v1"
MAX_MANIFEST_BYTES = 16 * 1024
FILES = ("dataset.jsonl", "baseline-plan.json", "baseline-outcomes.json", "baseline-slices.json",
         "candidate-plan.json", "candidate-outcomes.json", "candidate-slices.json", "report.json")
LIMITS = (MAX_DATASET_BYTES, MAX_PLAN_BYTES, MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES,
          MAX_PLAN_BYTES, MAX_OUTCOMES_BYTES, MAX_PLAN_BYTES, MAX_REPORT_BYTES)
LIMITATIONS = [
    "contains_raw_messages_labels_identifiers_and_metadata_keep_entire_bundle_private",
    "not_anonymized_redacted_encrypted_or_safe_for_label_withheld_evaluator_handoff",
    "hashes_and_replay_are_not_source_authentication_or_proof_of_execution",
    "a_consistently_rewritten_bundle_can_pass_without_authenticating_its_claims",
    "matching_incomplete_or_failed_studies_is_not_a_performance_or_deployment_pass",
    "no_model_rerun_population_inference_fairness_or_compliance_certification",
    "trusted_quiescent_filesystem_not_atomic_capture_or_crash_transaction",
    "private_mode_bits_are_not_a_full_acl_transport_or_disclosure_risk_assessment",
]


def _sources(paths, *, private=False):
    # Result bytes are compared, not parsed: even an empty report is a mismatch.
    # The seven replay inputs must still be nonempty valid source evidence.
    return {name: read_regular_file(Path(path), maximum=limit, private=private,
                                    allow_empty=name == "report.json",
                                    label="private trial review evidence")
            for name, path, limit in zip(FILES, paths, LIMITS, strict=True)}


def _manifest(raw):
    return {"schema": SCHEMA, "profile": "operational-group-comparison-v1",
            "contains_private_source": True,
            "files": {name: {"bytes": len(raw[name]), "sha256": _sha(raw[name])} for name in FILES},
            "limitations": list(LIMITATIONS)}


def _reconstruct(raw):
    with tempfile.TemporaryDirectory(prefix="lure-trial-review-") as temporary:
        paths = [Path(temporary) / name for name in FILES[:-1]]
        for name, path in zip(FILES[:-1], paths, strict=True):
            _write_new(path, raw[name])
        result = compare_trial_slices(*paths)
    return result, raw["report.json"] == _json_bytes(result)


def _directory(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or root.parent.is_symlink():
        raise ValueError("trial review must be a nonsymlink directory with exactly nine fixed files")
    if os.name == "posix" and info.st_mode & 0o077:
        raise ValueError("trial review directory must not grant group or world access")
    expected = set(FILES) | {"manifest.json"}
    seen = set()
    with os.scandir(root) as entries:
        for entry in entries:
            if entry.name not in expected or entry.name in seen:
                raise ValueError("trial review contains unexpected directory entries")
            seen.add(entry.name)
    if seen != expected:
        raise ValueError("trial review requires exactly nine fixed files")


def _capture(root):
    _directory(root)
    raw = _sources([root / name for name in FILES], private=True)
    manifest = read_regular_file(root / "manifest.json", maximum=MAX_MANIFEST_BYTES,
                                 private=True, allow_empty=True,
                                 label="private trial review manifest")
    _directory(root)
    return raw, manifest


def verify_trial_review(bundle):
    """Reconstruct solely from fixed local files; never follow manifest paths."""
    root = Path(bundle)
    raw, supplied = _capture(root)
    result, report_matches = _reconstruct(raw)
    manifest_matches = supplied == _json_bytes(_manifest(raw))
    if _capture(root) != (raw, supplied):
        raise ValueError("trial review bundle changed during verification")
    return {"schema": "lurebench-trial-review-verification-v1",
            "matches_replay": manifest_matches and report_matches,
            "manifest_matches": manifest_matches, "report_matches": report_matches,
            "replayed_state": result["state"], "coverage": result["coverage"],
            "manifest_sha256": _sha(supplied), "report_sha256": _sha(raw["report.json"]),
            "limitations": list(LIMITATIONS)}


def export_trial_review(dataset, baseline_plan, baseline_outcomes, baseline_slices,
                        candidate_plan, candidate_outcomes, candidate_slices, report, output,
                        *, include_private_source=False):
    """Create a private review directory; never silently regenerate a supplied report.

    Acknowledgement is required even for synthetic inputs. Existing entries are
    never replaced. On I/O failure an incomplete private directory may remain;
    manifest publication is last, and a partial directory cannot verify.
    """
    if include_private_source is not True:
        raise ValueError("explicitly acknowledge inclusion of the entire private labeled source")
    paths = (dataset, baseline_plan, baseline_outcomes, baseline_slices,
             candidate_plan, candidate_outcomes, candidate_slices, report)
    raw = _sources(paths)
    result, report_matches = _reconstruct(raw)
    if not report_matches:
        raise ValueError("the supplied group comparison does not exactly reproduce")
    if _sources(paths) != raw:
        raise ValueError("trial review sources changed during export")
    root = Path(output)
    if root.parent.is_symlink():
        raise ValueError("trial review output parent must not be a symlink")
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name in FILES:
        _write_new(root / name, raw[name])
    manifest = _json_bytes(_manifest(raw))
    _write_new(root / "manifest.json", manifest)
    verified = verify_trial_review(root)
    if not verified["matches_replay"] or verified["manifest_sha256"] != _sha(manifest):
        raise ValueError("exported trial review did not reproduce the captured study")
    return {"schema": "lurebench-trial-review-export-v1", "matches_replay": True,
            "files": len(FILES) + 1, "bytes": sum(map(len, raw.values())) + len(manifest),
            "replayed_state": result["state"], "coverage": result["coverage"],
            "manifest_sha256": _sha(manifest), "limitations": list(LIMITATIONS)}
