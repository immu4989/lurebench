"""Fixed synthetic scores: a strong pooled average can hide an operational gap."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure, save_jsonl
from lurebench.trial_slices import prepare_trial_slices, verify_trial_slices, write_trial_slices
from lurebench.trials import prepare_trials


def run(output: Path) -> dict:
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "messages.jsonl"
    records = [Lure(f"synthetic-{i}", f"Synthetic test message {i}; no actual recipient.",
                    i % 2, "human", "phishing" if i % 2 else "benign",
                    meta={"reviewed_language": "en" if i < 4 else "es"} if i < 5 else {})
               for i in range(6)]
    save_jsonl(records, dataset)
    study = output / "study"
    prepare_trials(dataset, study, task="fraud", name="synthetic-fixture",
                   context="fixed-scores-not-model-measurements", trials=2, threshold=0.5)
    declaration = output / "slices.json"
    prepare_trial_slices(dataset, study / "plan.json", declaration,
                         field="meta.reviewed_language", values=["en", "es", "fr"])
    outcomes = json.loads((study / "outcomes.json").read_bytes())
    for row in outcomes["outcomes"]:
        index = int(row["id"].split("-")[1])
        if index == 5:
            row.update(status="error" if row["trial"] == 1 else "pending",
                       error_code="timeout" if row["trial"] == 1 else None)
        else:
            truth = index % 2 if index < 4 else 1 - index % 2
            row.update(status="scored", score=0.9 if truth else 0.1)
    observed = output / "synthetic-outcomes.json"
    _write_new(observed, _json_bytes(outcomes))
    sources = dataset, study / "plan.json", declaration, observed
    report_path = output / "slice-report.json"
    report = write_trial_slices(*sources, report_path)
    if not verify_trial_slices(*sources, report_path)["matches_replay"]:
        raise ValueError("synthetic operational partition did not reproduce")
    summary = {"schema": "lurebench-trial-slice-demo-v1", "synthetic": True,
               "state": report["state"], "provider_calls": 0,
               "overall_answered_accuracy": report["overall"]["attempts"]["answered_only_accuracy"]["value"],
               "declared_groups": [{"value": group["value"], "records": group["study"]["records"],
                                    "answered_accuracy": group["attempts"]["answered_only_accuracy"]["value"]}
                                   for group in report["groups"] if group["kind"] == "declared"],
               "coverage": report["coverage"], "report": "slice-report.json",
               "message": "Fixed scores, not measurements: pooled 80% hides a 0% group and missing coverage."}
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demo directory")
    args = parser.parse_args(argv)
    try:
        summary = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"slice demo rejected ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
