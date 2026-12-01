"""Synthetic external predictions -> private imports -> paired panel, offline.

Fixture scores use labels on purpose. This is a workflow tutorial, NOT detector
performance. The output directory must be new and have a trusted existing parent.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from lurebench.panel import run_cached_panel, verify_cached_panel
from lurebench.predictions import (
    _json_bytes,
    _write_new,
    import_predictions,
    prediction_template,
    verify_predictions,
)
from lurebench.schema import Lure, save_jsonl


def run_demo(output: Path) -> dict:
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("tutorial parent must not be a symlink")
    output.mkdir(mode=0o700, exist_ok=False)
    records = [Lure(id=f"synthetic-{i}", text=f"Synthetic offline fixture {i}, not a real email.",
                    label=int(i < 4), source="human", typology="phishing" if i < 4 else "benign",
                    meta={"family_id": f"family-{i // 2}", "synthetic": True}) for i in range(8)]
    dataset = output / "messages.jsonl"
    save_jsonl(records, dataset)
    entries = []
    for identifier in ("baseline", "candidate"):
        value = prediction_template(dataset, task="fraud", name=f"synthetic-{identifier}",
                                    context="label-based-fixture-NOT-performance")
        for i, row in enumerate(value["records"]):
            score = .1 if identifier == "baseline" else (.9 if records[i].label else .1)
            row.update(status="scored", score=score)
            if identifier == "candidate" and i == 7:
                row.update(status="abstained", score=None)
        source = output / f"{identifier}-predictions.json"
        _write_new(source, _json_bytes(value))
        bundle = output / identifier
        receipt = import_predictions(dataset, source, bundle)
        assert verify_predictions(dataset, source, bundle)["matches_replay"]
        entries.append({"id": identifier, "name": value["detector"]["name"],
                        "cache": f"{identifier}/scores.json", "threshold": .5,
                        "namespace": receipt["detector"]["namespace"]})
    plan = {"schema_version": 1, "task": "fraud", "pairing_unit": "lineage",
            "baseline": entries[0], "candidates": entries[1:]}
    plan_path = output / "plan.json"
    _write_new(plan_path, _json_bytes(plan))
    report = run_cached_panel(dataset, plan_path)
    _write_new(output / "report.json", _json_bytes(report))
    assert verify_cached_panel(dataset, plan_path, output / "report.json")["matches_replay"]
    tutorial = {**report, "demonstration": {"synthetic": True,
                "scores": "fixed_label_based_fixtures_not_model_predictions"}}
    _write_new(output / "tutorial.json", _json_bytes(tutorial))
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    run_demo(args.out)
    print("Synthetic workflow verified. Open tutorial.json in LureScope; not detector performance.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
