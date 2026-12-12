"""Show a stored-label improvement reversing under disputed references, offline.

All text, judgments and scores are fixed synthetic fixtures, not real messages,
authenticated reviews or model measurements. No model or provider is called.
Run with --out pointing to a NEW directory in a trusted, existing parent.
The private directory retains the inputs, untouched pending/unreviewed templates,
both comparison reports and a source-replay verification. Replay is not proof of
execution or deployment suitability; no dataset labels are changed.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_sensitivity import verify_label_sensitivity, write_label_sensitivity
from lurebench.local_io import read_regular_file
from lurebench.predictions import _json_bytes, _write_new
from lurebench.schema import Lure
from lurebench.trial_comparison import verify_trial_comparison, write_trial_comparison
from lurebench.trials import MAX_OUTCOMES_BYTES, prepare_trials


def run(output: Path) -> dict:
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("demo parent must not be a symlink")
    output.mkdir(mode=0o700, parents=False, exist_ok=False)

    # Each row declares ID, stored label, two judgments and the two fixed scores.
    # Judgments and scores are supplied fixtures, never inferred from the label.
    fixtures = (
        ("synthetic-agreed-benign", 0, ["benign", "benign"], 0.1, 0.1),
        ("synthetic-agreed-fraud", 1, ["fraud", "fraud"], 0.9, 0.9),
        ("synthetic-disputed", 1, ["fraud", "benign"], 0.1, 0.9),
        ("synthetic-uncertain", 0, ["uncertain", "benign"], 0.1, 0.1),
        ("synthetic-unreviewed", 1, ["unreviewed", "fraud"], 0.9, 0.9),
    )
    records = [Lure(
        id=identifier, text=f"Synthetic reporting fixture {identifier}; not a real message.",
        label=label, source="human", typology="phishing" if label else "benign",
        meta={"synthetic": True},
    ) for identifier, label, _, _, _ in fixtures]
    dataset = output / "messages.jsonl"
    # Unlike replacement-oriented dataset saving, every publication is create-only.
    _write_new(dataset, b"".join(_json_bytes(record.to_dict()) for record in records))

    sources = [dataset]
    for name, score_column in (("baseline", 3), ("candidate", 4)):
        study = output / name
        prepare_trials(dataset, study, task="fraud", name=f"synthetic/{name}",
                       context="fixed-fixture-not-model-measurement", trials=2, threshold=0.5)
        outcomes = json.loads(read_regular_file(study / "outcomes.json",
                                               maximum=MAX_OUTCOMES_BYTES))
        scores = {row[0]: row[score_column] for row in fixtures}
        for row in outcomes["outcomes"]:
            row.update(status="scored", score=scores[row["id"]])
        observed = output / f"{name}-observed.json"
        _write_new(observed, _json_bytes(outcomes))
        sources.extend((study / "plan.json", observed))

    legacy_path = output / "legacy-comparison.json"
    legacy = write_trial_comparison(*sources, legacy_path)
    if not verify_trial_comparison(*sources, legacy_path)["matches_replay"]:
        raise ValueError("synthetic stored-label comparison did not reproduce")

    evidence = prepare_label_evidence(
        dataset, output / "evidence-template.json",
        reviewers=["synthetic-reviewer-a", "synthetic-reviewer-b"],
        rubric="synthetic-demo-rubric-v1",
    )
    judgments = {row[0]: row[2] for row in fixtures}
    for row in evidence["records"]:
        row["judgments"] = list(judgments[row["id"]])
    evidence_path = output / "evidence.json"
    _write_new(evidence_path, _json_bytes(evidence))
    sources.append(evidence_path)

    report_path = output / "label-sensitivity.json"
    report = write_label_sensitivity(*sources, report_path)
    verification = verify_label_sensitivity(*sources, report_path)
    if not verification["matches_replay"]:
        raise ValueError("synthetic label sensitivity did not reproduce")
    _write_new(output / "replay.json", _json_bytes(verification))

    analysis = report["analysis"]
    summary = {
        "schema": "lurebench-label-sensitivity-demo-v1", "synthetic": True,
        "provider_calls": 0, "matches_replay": True,
        "sources": dict(zip(
            ("dataset", "baseline_plan", "baseline_outcomes", "candidate_plan",
             "candidate_outcomes", "evidence"),
            (path.relative_to(output).as_posix() for path in sources), strict=True,
        )),
        "legacy_report": legacy_path.name, "report": report_path.name, "replay": "replay.json",
        "baseline_answered_accuracy": legacy["baseline"]["attempts"]["answered_only_accuracy"]["value"],
        "candidate_answered_accuracy": legacy["candidate"]["attempts"]["answered_only_accuracy"]["value"],
        "original": analysis["original"], "observed": analysis["observed"],
        "completion": analysis["completion"], "review_coverage": report["review_coverage"],
        "message": (
            "Fixed scores, not model measurements: stored-label accuracy rises from 80% to 100%, "
            "but choosing benign for the disputed case reverses the candidate-minus-baseline "
            "correct-count difference from +2 to -2, holding other references at stored labels. "
            "Every case remains included; uncertain and unreviewed cases have identical outputs "
            "across systems. Completed trials make completion and observed bounds equal. "
            "This is an allowed-reference example, not adjudication or a performance guarantee."
        ),
        "warning": (
            "Raw identifiers, counts and hashes remain private, not anonymized. "
            "Reviewer agreement is a working assumption; replay does not authenticate execution. "
            "Keep inputs in trusted, quiescent directories."
        ),
    }
    _write_new(output / "demo.json", _json_bytes(summary))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new private demo directory")
    args = parser.parse_args(argv)
    try:
        summary = run(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"label sensitivity demo rejected ({type(exc).__name__}); existing outputs retained\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
