"""Demonstrate coupled reference-rate bounds with synthetic offline fixtures.

Source-branch only. No model, provider, reviewer or network service is called.
Choose a NEW directory in an existing trusted, quiescent parent. All inputs,
untouched pending/unreviewed templates, the report and exact-byte replay result
are retained privately. Replay checks reproducibility, not execution or truth.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_rates import verify_label_rates, write_label_rates
from lurebench.label_rates_math import compute_label_rates
from lurebench.local_io import read_regular_file
from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure
from lurebench.trials import MAX_OUTCOMES_BYTES, prepare_trials

SOURCE_NAMES = (
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
    "candidate_outcomes", "evidence",
)

# ID, stored label, supplied judgments, baseline slots, candidate slots.
# Scores below are fixed encodings of these fixture outcomes, never inference.
FIXTURES = (
    ("synthetic-required-benign", 0, ("benign", "benign"),
     ("positive", "negative"), ("negative", "negative")),
    ("synthetic-optional-minus", 1, ("fraud", "benign"),
     ("positive", "positive"), ("negative", "negative")),
    ("synthetic-optional-plus", 0, ("uncertain", "unreviewed"),
     ("negative", "negative"), ("positive", "positive")),
    ("synthetic-required-fraud", 1, ("fraud", "fraud"),
     ("pending", "error"), ("abstained", "pending")),
)


def _conditional_examples() -> dict:
    """Pure illustrations; only the main report has the six-source replay."""
    examples = {}
    for name, labels in (("one_ambiguous_case", [0, 1]), ("benign_only", [0])):
        cases = [{
            "id": f"synthetic-{name}", "original_label": 0, "allowed_labels": labels,
            "baseline": {"positive": 0, "negative": 2, "abstained": 0,
                         "error": 0, "pending": 0},
            "candidate": {"positive": 2, "negative": 0, "abstained": 0,
                          "error": 0, "pending": 0},
        }]
        examples[name] = {"cases": cases, "analysis": compute_label_rates(cases)}
    return examples


def run(output: Path) -> dict:
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)

    records = [Lure(
        id=identifier, text=f"Synthetic rate fixture {identifier}; not a real message.",
        label=label, source="human", typology="phishing" if label else "benign",
        meta={"synthetic": True},
    ) for identifier, label, _, _, _ in FIXTURES]
    dataset = output / "messages.jsonl"
    _write_new(dataset, b"".join(_json_bytes(record.to_dict()) for record in records))

    sources = [dataset]
    for name, column in (("baseline", 3), ("candidate", 4)):
        study = output / name
        prepare_trials(dataset, study, task="fraud", name=f"synthetic/{name}",
                       context="fixed-rate-fixture-not-model-measurement",
                       trials=2, threshold=0.5)
        outcomes = json.loads(read_regular_file(study / "outcomes.json",
                                               maximum=MAX_OUTCOMES_BYTES))
        slots = {fixture[0]: fixture[column] for fixture in FIXTURES}
        for row in outcomes["outcomes"]:
            outcome = slots[row["id"]][row["trial"] - 1]
            if outcome in ("positive", "negative"):
                row.update(status="scored", score=0.9 if outcome == "positive" else 0.1)
            else:
                row.update(status=outcome, score=None,
                           error_code="timeout" if outcome == "error" else None)
        observed = output / f"{name}-observed.json"
        _write_new(observed, _json_bytes(outcomes))
        sources.extend((study / "plan.json", observed))

    evidence = prepare_label_evidence(
        dataset, output / "evidence-template.json",
        reviewers=["synthetic-reviewer-a", "synthetic-reviewer-b"],
        rubric="synthetic-rate-demo-rubric-v1",
    )
    judgments = {fixture[0]: fixture[2] for fixture in FIXTURES}
    for row in evidence["records"]:
        row["judgments"] = list(judgments[row["id"]])
    evidence_path = output / "evidence.json"
    _write_new(evidence_path, _json_bytes(evidence))
    sources.append(evidence_path)

    report_path = output / "label-rates.json"
    report = write_label_rates(*sources, report_path)
    verification = verify_label_rates(*sources, report_path)
    if not verification["matches_replay"]:
        raise ValueError("synthetic label rates did not reproduce")

    summary = {
        "schema": "lurebench-label-rates-demo-v1", "synthetic": True,
        "provider_calls": 0, "matches_replay": True,
        "sources": dict(zip(SOURCE_NAMES,
                            (path.relative_to(output).as_posix() for path in sources),
                            strict=True)),
        "report": report_path.name, "replay": "replay.json",
        "analysis": report["analysis"],
        "conditional_examples": _conditional_examples(),
        "message": (
            "Fixed synthetic outcomes, not model measurements. The observed false-positive "
            "response difference is bounded by -3/4 and 1/4: selecting an optional case "
            "changes BOTH the count difference and the shared scheduled-slot denominator. "
            "The independent-extrema shortcut -3/2 is unattainable. These rate differences "
            "are -75 and +25 percentage points, not relative percent changes. Pending, "
            "error and abstained slots remain in the denominator. The separate one-case "
            "examples show conditional, marginal bounds and undefined classes, not joint "
            "performance or a statistical guarantee."
        ),
        "warning": (
            "Raw identifiers, counts and hashes remain private, not anonymized. "
            "Reviewer agreement and supplied outcomes are not authenticated truth. "
            "Exact replay is not execution authentication or deployment approval. "
            "Keep inputs in trusted, quiescent directories."
        ),
    }
    _write_new(output / "replay.json", _json_bytes(verification))
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demo directory")
    args = parser.parse_args(argv)
    try:
        summary = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"label rates demo rejected ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
