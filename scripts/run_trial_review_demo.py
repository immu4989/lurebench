"""Synthetic private reviewer bundle; no models, providers or actual messages."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from run_trial_slice_comparison_demo import run as comparison_demo

from lurebench.trial_review import export_trial_review, verify_trial_review


def run(output):
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    source = output / "source"
    comparison_demo(source)
    paths = [source / "messages.jsonl"]
    for name in ("baseline", "candidate"):
        paths.extend((source / name / "plan.json", source / (name + "-observed.json"),
                      source / (name + "-slices.json")))
    bundle = output / "review"
    receipt = export_trial_review(*paths, source / "comparison.json", bundle,
                                   include_private_source=True)
    verification = verify_trial_review(bundle)
    if not verification["matches_replay"]:
        raise ValueError("synthetic reviewer bundle did not reproduce")
    return {"schema": "lurebench-trial-review-demo-v1", "synthetic": True, "provider_calls": 0,
            "bundle": "review", "matches_replay": True, "study_state": receipt["replayed_state"],
            "files": receipt["files"],
            "warning": "Includes labeled raw synthetic source; real bundles require private handling."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demo directory")
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(2, f"private review demo rejected ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
