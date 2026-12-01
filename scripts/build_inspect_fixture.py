"""Build synthetic, deterministic Inspect 0.3.291 interoperability fixtures.

Requires the reference SDK only for this maintainer script. No eval(), task
imports, provider calls, task execution or real model measurements are performed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from lurebench.inspect_bridge import INSPECT_VERSION, PROFILE
from lurebench.schema import Lure, save_jsonl


def build(output: Path) -> None:
    import inspect_ai
    from inspect_ai.log import EvalLog

    if inspect_ai.__version__ != INSPECT_VERSION:
        raise ValueError("use the pinned Inspect reference version")
    output.mkdir(parents=True, exist_ok=True)
    dataset = output / "messages.jsonl"
    records = [
        Lure(id="synthetic-1", text="Synthetic test: verify the invoice at <<link>>.",
             label=1, source="ai", typology="phishing"),
        Lure(id="synthetic-2", text="Synthetic test: the library meeting is tomorrow.",
             label=0, source="human", typology="benign"),
    ]
    save_jsonl(records, dataset)
    declaration = {
        "schema": PROFILE, "task": "fraud", "scorer": "fraud_probability",
        "score_semantics": "positive_class_probability",
        "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
    }
    log = EvalLog.model_validate({
        "version": 2, "status": "success", "total_samples": 2,
        "eval": {
            "eval_id": "synthetic-eval", "run_id": "synthetic-run",
            "created": "2026-11-19T00:00:00Z", "task": "synthetic_probability_fixture",
            "model": "synthetic/no-model-executed",
            "dataset": {"samples": 2, "sample_ids": [r.id for r in records]},
            "config": {"epochs": 1, "retry_on_error": 0},
            "packages": {"inspect_ai": INSPECT_VERSION},
            "metadata": {"lurebench": declaration, "synthetic": True},
        },
        "results": {
            "total_samples": 2, "completed_samples": 2,
            "scores": [{"name": "fraud_probability", "scorer": "fraud_probability",
                        "scored_samples": 2, "unscored_samples": 0}],
        },
        "samples": [
            {"id": r.id, "epoch": 1, "input": r.text, "target": str(r.label),
             "scores": {"fraud_probability": {"value": score}}}
            for r, score in zip(records, (0.8, 0.2), strict=True)
        ],
    })
    raw = json.dumps(log.model_dump(exclude_none=True, mode="json"),
                     indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    (output / "probabilities.json").write_text(raw, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True,
                        help="maintainer fixture directory; regenerates its two files")
    args = parser.parse_args()
    build(args.out)


if __name__ == "__main__":
    main()
