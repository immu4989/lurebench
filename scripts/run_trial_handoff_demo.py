"""Synthetic repeated-trial handoff with every outcome state, no model calls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.predictions import _json_bytes, _write_new
from lurebench.receipts import canonical_json
from lurebench.schema import Lure
from lurebench.trial_handoff import (
    convert_trial_handoff,
    prepare_trial_handoff,
    verify_trial_handoff,
    verify_trial_handoff_outcomes,
)
from lurebench.trials import prepare_trials, verify_trial_report, write_trial_report


def run(output):
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    dataset = output / "private-dataset.jsonl"
    records = [Lure("internal-positive", "Synthetic payment verification at <<link>>.", 1, "ai", "phishing"),
               Lure("internal-negative", "Synthetic meeting notice: tomorrow at noon.", 0, "human", "benign")]
    _write_new(dataset, b"".join(canonical_json(record.to_dict()) + b"\n" for record in records))
    prepare_trials(dataset, output / "study", task="fraud", name="synthetic-no-model",
                   context="fixed-synthetic-outcomes-not-a-measurement", trials=3, threshold=.5)
    plan = output / "study/plan.json"
    bundle = output / "handoff"
    prepare_trial_handoff(dataset, plan, bundle)
    if not verify_trial_handoff(dataset, plan, bundle)["matches_replay"]:
        raise ValueError("synthetic handoff did not reproduce")
    response = json.loads((bundle / "share/response-template.json").read_bytes())
    for index, row in enumerate(response["outcomes"]):
        status = ("scored", "error", "pending", "abstained", "scored", "scored")[index]
        row.update(status=status, score=.5 if status == "scored" else None,
                   error_code="timeout" if status == "error" else None)
    response["outcomes"].reverse()
    returned = output / "synthetic-response.json"
    _write_new(returned, _json_bytes(response))
    converted = output / "converted"
    result = convert_trial_handoff(dataset, plan, bundle, returned, converted)
    if not verify_trial_handoff_outcomes(dataset, plan, bundle, returned, converted)["matches_replay"]:
        raise ValueError("synthetic conversion did not reproduce")
    report = output / "trial-report.json"
    write_trial_report(dataset, plan, converted / "outcomes.json", report)
    if not verify_trial_report(dataset, plan, converted / "outcomes.json", report)["matches_replay"]:
        raise ValueError("synthetic trial report did not reproduce")
    summary = {"schema": "lurebench-trial-handoff-demo-v1", "synthetic": True, "model_calls": 0,
               "state": result["state"], "counts": result["counts"], "matches_replay": True,
               "warning": "Only share approved share/ files; text is unredacted. Fixed scores are not model measurements."}
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"trial handoff demo failed ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
