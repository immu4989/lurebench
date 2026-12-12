"""Pure finite-cohort sensitivity to one shared reference label per case.

Bounds are marginal count differences, not confidence intervals. Reference labels
are shared across systems and trials; pending completions are not paired across
systems. This module performs no source loading, adjudication or model execution.
"""
from __future__ import annotations

SCHEMA = "lurebench-label-sensitivity-analysis-v1"
MAX_RECORDS = 10_000
MAX_TRIALS = 100
MAX_OBSERVATIONS = 50_000
_CASE_FIELDS = frozenset({"id", "original_label", "allowed_labels", "baseline", "candidate"})
_OUTCOMES = ("positive", "negative", "abstained", "error", "pending")
_METRICS = ("correct", "wrong")
_SYSTEMS = ("baseline", "candidate")


def _fields(value: object, expected: frozenset[str]) -> dict:
    # Check size before constructing a set so malformed objects cannot expand work.
    if not isinstance(value, dict) or len(value) != len(expected) or set(value) != expected:
        raise ValueError("label sensitivity fields do not match the supported contract")
    return value


def _counts(value: object) -> dict:
    counts = _fields(value, frozenset(_OUTCOMES))
    if any(type(counts[key]) is not int or not 0 <= counts[key] <= MAX_TRIALS
           for key in _OUTCOMES):
        raise ValueError("outcome counts must be bounded nonnegative integers")
    if not 1 <= sum(counts.values()) <= MAX_TRIALS:
        raise ValueError("each system requires 1 through 100 trials per case")
    return {key: counts[key] for key in _OUTCOMES}


def _bound(lower: int, upper: int) -> dict:
    direction = ("increased" if lower > 0 else "decreased" if upper < 0 else
                 "unchanged" if lower == upper == 0 else "unresolved")
    return {"lower": lower, "upper": upper, "direction": direction}


def compute_label_sensitivity(cases: list[dict]) -> dict:
    """Return exact recorded and completion count-difference intervals.

    Inputs must form a nonempty, bounded cohort with one common positive trial
    count. Invalid shapes, labels, identifiers, counts or work limits raise
    ``ValueError``. All admitted mutable fields are copied into the result; no
    input is changed or retained as mutable result state.

    For each case, the same allowed reference is applied to both systems and all
    trials. Each metric's pending-completion extremes are separately attainable;
    correct and wrong extremes need not be jointly attainable.
    """
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_RECORDS:
        raise ValueError("label sensitivity requires 1 through 10000 cases")

    seen = set()
    trials_per_record = None
    admitted = []
    for raw_case in cases:
        case = _fields(raw_case, _CASE_FIELDS)
        identifier = case["id"]
        if (not isinstance(identifier, str) or not 1 <= len(identifier) <= 256
                or not identifier.strip() or any(
                    ord(char) < 32 or 0x7F <= ord(char) <= 0x9F
                    or 0xD800 <= ord(char) <= 0xDFFF for char in identifier
                )):
            raise ValueError("case IDs must be bounded nonblank strings without controls")
        if identifier in seen:
            raise ValueError("case IDs must be distinct")
        seen.add(identifier)

        original_label = case["original_label"]
        if type(original_label) is not int or original_label not in (0, 1):
            raise ValueError("original labels must be integer zero or one")
        allowed_labels = case["allowed_labels"]
        if (not isinstance(allowed_labels, list) or len(allowed_labels) not in (1, 2)
                or any(type(label) is not int for label in allowed_labels)
                or allowed_labels not in ([0], [1], [0, 1])):
            raise ValueError("allowed labels must be exactly [0], [1] or [0, 1]")

        baseline, candidate = _counts(case["baseline"]), _counts(case["candidate"])
        total = sum(baseline.values())
        if sum(candidate.values()) != total:
            raise ValueError("both systems must have equal trial totals per case")
        if trials_per_record is None:
            trials_per_record = total
            if len(cases) * total > MAX_OBSERVATIONS:
                raise ValueError("label sensitivity exceeds the per-system observation limit")
        elif total != trials_per_record:
            raise ValueError("all cases must have the same trial total")
        admitted.append({
            "id": identifier, "original_label": original_label,
            "allowed_labels": list(allowed_labels), "baseline": baseline, "candidate": candidate,
        })

    outcomes = {system: dict.fromkeys(_OUTCOMES, 0) for system in _SYSTEMS}
    original = dict.fromkeys(_METRICS, 0)
    interval_totals = {
        kind: {metric: [0, 0] for metric in _METRICS}
        for kind in ("observed", "completion")
    }
    for case in admitted:
        baseline, candidate = case["baseline"], case["candidate"]
        # Index by a single shared reference, never choose a label per system/trial.
        correct_differences = (
            candidate["negative"] - baseline["negative"],
            candidate["positive"] - baseline["positive"],
        )
        differences = {"correct": correct_differences, "wrong": correct_differences[::-1]}
        case["original"] = {}
        case["observed"] = {}
        case["completion"] = {}
        for metric in _METRICS:
            values = differences[metric]
            recorded = values[case["original_label"]]
            lower = min(values[label] for label in case["allowed_labels"])
            upper = max(values[label] for label in case["allowed_labels"])
            case["original"][metric] = recorded
            case["observed"][metric] = _bound(lower, upper)
            case["completion"][metric] = _bound(
                lower - baseline["pending"], upper + candidate["pending"],
            )
            original[metric] += recorded
            for kind in interval_totals:
                interval_totals[kind][metric][0] += case[kind][metric]["lower"]
                interval_totals[kind][metric][1] += case[kind][metric]["upper"]
        for system in _SYSTEMS:
            for outcome in _OUTCOMES:
                outcomes[system][outcome] += case[system][outcome]

    return {
        "schema": SCHEMA,
        "records": len(admitted),
        "trials_per_record": trials_per_record,
        "total_observations_per_system": len(admitted) * trials_per_record,
        "outcomes": outcomes,
        "original": original,
        "observed": {metric: _bound(*interval_totals["observed"][metric]) for metric in _METRICS},
        "completion": {
            metric: _bound(*interval_totals["completion"][metric]) for metric in _METRICS
        },
        "cases": admitted,
    }
