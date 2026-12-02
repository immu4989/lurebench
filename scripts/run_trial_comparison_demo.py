"""Demonstrate equal-average but different-case repeated-trial outcomes, offline."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_comparison import verify_trial_comparison, write_trial_comparison
from lurebench.trials import prepare_trials


def run(output: Path, *, count_changes=False) -> dict:
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "messages.jsonl"
    save_jsonl([Lure("synthetic-positive", "Synthetic request: verify at <<link>>.", 1, "ai", "phishing"),
                Lure("synthetic-negative", "Synthetic notice: the meeting is tomorrow.", 0, "human", "benign")],
               dataset)
    for name, probability in (("baseline", .9), ("candidate", .1)):
        study = output / name
        prepare_trials(dataset, study, task="fraud", name=f"synthetic/{name}",
                       context="fixed-fixture-no-model-execution", trials=4 if count_changes else 2, threshold=.5)
        outcomes = json.loads((study / "outcomes.json").read_bytes())
        for row in outcomes["outcomes"]:
            # Both cases change frequency without changing any binary pattern.
            score = (.9 if row["trial"] <= (3 if name == "baseline" else 1) else .1) if count_changes else probability
            row.update(status="scored", score=score)
        _write_new(output / f"{name}-observed.json", _json_bytes(outcomes))
    sources = (dataset, output / "baseline/plan.json", output / "baseline-observed.json",
               output / "candidate/plan.json", output / "candidate-observed.json")
    report = output / "comparison.json"
    result = write_trial_comparison(*sources, report, count_changes=count_changes)
    if not verify_trial_comparison(*sources, report)["matches_replay"]:
        raise ValueError("synthetic trial comparison did not reproduce")
    summary = {
        "schema": "lurebench-trial-comparison-demo-v1", "synthetic": True,
        "message": "Fixed scores, not model measurements: equal averages do not cancel changed cases.",
        "baseline_answered_accuracy": result["baseline"]["attempts"]["answered_only_accuracy"]["value"],
        "candidate_answered_accuracy": result["candidate"]["attempts"]["answered_only_accuracy"]["value"],
        "case_changes": result["case_changes"], "report": "comparison.json",
    }
    if count_changes:
        summary["count_change_summary"] = result["count_change_summary"]
        summary["message"] = "Fixed scores, not model measurements: equal averages and binary patterns hide frequency changes."
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demonstration directory")
    parser.add_argument("--count-changes", action="store_true", help="demonstrate v2 frequency changes")
    args = parser.parse_args(argv)
    try:
        summary = run(args.out, count_changes=args.count_changes)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"trial comparison demo failed ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
