"""Synthetic label-withheld handoff, no model/network and no performance claim."""

import argparse
import json
from pathlib import Path

from lurebench.handoff import (
    convert_handoff,
    prepare_handoff,
    verify_handoff,
    verify_handoff_predictions,
)
from lurebench.predictions import _write_new, import_predictions
from lurebench.receipts import canonical_json
from lurebench.schema import Lure


def run(output: Path):
    if output.parent.is_symlink():
        raise ValueError("demo output parent must not be a symlink")
    output.mkdir(mode=0o700, exist_ok=False)
    dataset = output / "synthetic-private-dataset.jsonl"
    rows = [Lure("internal-positive", "Synthetic urgent payment example", 1, "human", "phishing"),
            Lure("internal-negative", "Synthetic meeting agenda example", 0, "human", "benign")]
    _write_new(dataset, b"".join(canonical_json(row.to_dict()) + b"\n" for row in rows))
    bundle = output / "handoff"
    prepared = prepare_handoff(dataset, bundle, task="fraud", name="synthetic-no-model",
                               context="demo-only-fixed-probability")
    response = json.loads((bundle / "share/response-template.json").read_bytes())
    for row in response["records"]:
        row.update(status="scored", score=.5)
    response_file = output / "synthetic-response.json"
    _write_new(response_file, canonical_json(response) + b"\n")
    predictions = output / "mapped-predictions.json"
    convert_handoff(dataset, bundle, response_file, predictions)
    if not verify_handoff(dataset, bundle)["matches_replay"] or not verify_handoff_predictions(
        dataset, bundle, response_file, predictions
    )["matches_replay"]:
        raise ValueError("synthetic handoff did not reproduce")
    receipt = import_predictions(dataset, predictions, output / "replay-import")
    return {"synthetic_only": True, "model_calls": 0, "records": prepared["records"],
            "roundtrip": "reproduced", "import_counts": receipt["counts"],
            "warning": "do not share the private plan or labeled dataset; no accuracy claim"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.out), indent=2))


if __name__ == "__main__":
    main()
