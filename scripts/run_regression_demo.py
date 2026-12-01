"""Demonstrate deliberate regression failures using synthetic label-based scores.

Run from a reviewed source checkout. No detector, provider, or external service.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from lurebench.local_io import read_regular_file
from lurebench.predictions import _json_bytes, _write_new, prediction_template
from lurebench.regression_comparison import (
    verify_regression_comparison,
    write_regression_comparison,
)
from lurebench.regressions import (
    MAX_DATASET_BYTES,
    prepare_regressions,
    verify_regressions,
    write_regression_report,
)
from lurebench.schema import load_jsonl


def run_demo(output):
    output = Path(output)
    source = Path(__file__).resolve().parents[1] / "data/samples/regression.jsonl"
    raw = read_regular_file(source, maximum=MAX_DATASET_BYTES)
    if output.parent.is_symlink():
        raise ValueError("tutorial output parent must be trusted")
    output.mkdir(mode=0o700, exist_ok=False)
    dataset, plan, predictions, report = (
        output / name for name in ("cases.jsonl", "plan.json", "predictions.json", "report.json")
    )
    _write_new(dataset, raw)
    prepare_regressions(dataset, plan, name="synthetic-fixture",
                        context="label-based-NOT-model-performance", threshold=.5)
    value = prediction_template(dataset, task="fraud", name="synthetic-fixture",
                                context="label-based-NOT-model-performance")
    labels = {record.id: record.label for record in load_jsonl(dataset)}
    for row in value["records"]:
        row.update(status="scored", score=.9 if labels[row["id"]] else .1)
        if row["id"] == "invoice-bec":
            row["score"] = .1
        elif row["id"] == "verify-zero-width":
            row.update(status="abstained", score=None)
    _write_new(predictions, _json_bytes(value))
    result = write_regression_report(dataset, plan, predictions, report)
    assert result["counts"] == {
        "cases": 6, "declared_lineage_components": 3, "passed": 4,
        "mismatched": 1, "abstained": 1, "failed": 2,
    }
    assert verify_regressions(dataset, plan, predictions, report)["matches_replay"]
    candidate_plan, candidate_predictions, change_report = (
        output / name for name in ("candidate-plan.json", "candidate-predictions.json", "comparison.json")
    )
    prepare_regressions(dataset, candidate_plan, name="synthetic-candidate",
                        context="label-based-NOT-model-performance", threshold=.5)
    candidate = prediction_template(dataset, task="fraud", name="synthetic-candidate",
                                    context="label-based-NOT-model-performance")
    for row in candidate["records"]:
        row.update(status="scored", score=.9 if labels[row["id"]] else .1)
        if row["id"] == "security-reminder":
            row["score"] = .9
    _write_new(candidate_predictions, _json_bytes(candidate))
    inputs = (dataset, plan, predictions, candidate_plan, candidate_predictions)
    changes = write_regression_comparison(*inputs, change_report)
    assert changes["counts"] == {"cases": 6, "declared_lineage_components": 3,
                                  "retained": 3, "regressed": 1, "recovered": 2, "unresolved": 0}
    assert not changes["no_new_failures"] and not changes["candidate_expectations_met"]
    assert verify_regression_comparison(*inputs, change_report)["matches_replay"]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="new private tutorial directory")
    args = parser.parse_args(argv)
    result = run_demo(args.out)
    print("Synthetic workflow verified: 4 passed, 1 mismatch, 1 abstention. "
          "Candidate recovers 2 but breaks 1 other case; total matches cannot hide it. "
          "Expectations deliberately unmet; not detector performance.")
    return 0 if result["counts"]["failed"] == 2 else 1


if __name__ == "__main__":
    raise SystemExit(main())
