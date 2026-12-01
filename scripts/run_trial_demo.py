"""Generate a private synthetic repeated-trial demonstration. No model calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials, verify_trial_report, write_trial_report


def run(output: Path) -> dict:
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "messages.jsonl"
    records = [
        Lure(id=f"synthetic-{index}", text=f"Synthetic trial case {index}; no real message.",
             label=int(index < 2), source="ai" if index % 2 == 0 else "human",
             typology="phishing" if index < 2 else "benign")
        for index in range(4)
    ]
    save_jsonl(records, dataset)
    study = output / "study"
    prepare_trials(dataset, study, task="fraud", name="synthetic/not-a-model",
                   context="fixed-fixture-no-inference", trials=3, threshold=0.5)
    outcomes = json.loads((study / "outcomes.json").read_bytes())
    pattern = ((0.9, 0.9, 0.9), (0.9, 0.1, "error"),
               (0.1, "abstained", 0.1), (0.9, 0.9, 0.9))
    for row in outcomes["outcomes"]:
        index = int(row["id"].split("-")[1])
        value = pattern[index][row["trial"] - 1]
        if isinstance(value, float):
            row.update(status="scored", score=value)
        else:
            row.update(status=value, score=None, error_code="timeout" if value == "error" else None)
    observed = output / "synthetic-outcomes.json"
    _write_new(observed, _json_bytes(outcomes))
    report_path = output / "report.json"
    report = write_trial_report(dataset, study / "plan.json", observed, report_path)
    if not verify_trial_report(dataset, study / "plan.json", observed, report_path)["matches_replay"]:
        raise ValueError("synthetic trial report failed reproduction")
    summary = {
        "schema": "lurebench-trial-demo-v1", "synthetic": True,
        "message": "Fixed examples, not model measurements or an operational pass.",
        "state": report["state"], "outcomes": report["attempts"]["outcomes"],
        "report": "report.json", "plan": "study/plan.json",
        "observed_outcomes": "synthetic-outcomes.json",
        "pending_template": "study/outcomes.json", "dataset": "messages.jsonl",
    }
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private output directory")
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"trial demo failed ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
