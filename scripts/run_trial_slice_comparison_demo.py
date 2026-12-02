"""Synthetic group change review: pooled improvement can coexist with new misses."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_slice_comparison import (
    verify_trial_slice_comparison,
    write_trial_slice_comparison,
)
from lurebench.trial_slices import prepare_trial_slices
from lurebench.trials import prepare_trials


def run(output: Path):
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "messages.jsonl"
    save_jsonl([Lure(f"synthetic-{i}", f"Synthetic message {i}; not actual agency data.",
                    1 - i % 2, "human", "phishing" if i % 2 == 0 else "benign",
                    meta={"cohort": "A" if i < 2 else "B"} if i < 4 else {}) for i in range(5)], dataset)
    sources = [dataset]
    for name in ("baseline", "candidate"):
        study = output / name
        prepare_trials(dataset, study, task="fraud", name=f"synthetic/{name}",
                       context="fixed-fixture-not-model-measurement", trials=4, threshold=0.5)
        slices = output / f"{name}-slices.json"
        prepare_trial_slices(dataset, study / "plan.json", slices, field="meta.cohort", values=["A", "B", "C"])
        outcomes = json.loads((study / "outcomes.json").read_bytes())
        for row in outcomes["outcomes"]:
            index = int(row["id"].split("-")[1])
            if index == 4:
                continue  # Missing metadata and all scheduled slots stay pending.
            correct = index == 0 if name == "baseline" else index != 0
            truth = 1 - index % 2
            positive = truth if correct else 1 - truth
            row.update(status="scored", score=0.9 if positive else 0.1)
        observed = output / f"{name}-observed.json"
        _write_new(observed, _json_bytes(outcomes))
        sources.extend([study / "plan.json", observed, slices])
    target = output / "comparison.json"
    report = write_trial_slice_comparison(*sources, target)
    if not verify_trial_slice_comparison(*sources, target)["matches_replay"]:
        raise ValueError("synthetic group comparison did not reproduce")
    group_a = report["groups"][0]
    summary = {"schema": "lurebench-trial-slice-comparison-demo-v1", "synthetic": True,
               "provider_calls": 0, "state": report["state"], "report": "comparison.json",
               "baseline_answered_accuracy": report["overall"]["baseline"]["attempts"]["answered_only_accuracy"]["value"],
               "candidate_answered_accuracy": report["overall"]["candidate"]["attempts"]["answered_only_accuracy"]["value"],
               "group_a_case_changes": group_a["case_changes"],
               "group_a_wrong_count_directions": group_a["count_change_summary"]["wrong"],
               "coverage": report["coverage"],
               "message": "Fixed scores: 25% to 75% overall still includes a newly worsened case in group A."}
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demo directory")
    args = parser.parse_args(argv)
    try:
        summary = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"group comparison demo rejected ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
