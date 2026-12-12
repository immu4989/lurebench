"""Exact finite reference-class rate differences, with no population inference.

The same reference determines membership and the denominator for BOTH systems.
Extrema condition on nonempty reference classes and retain their original count
fractions. Different metric/reference/completion extrema need not occur together.
"""
from __future__ import annotations

from .label_sensitivity_math import compute_label_sensitivity

SCHEMA = "lurebench-label-rates-analysis-v1"
DENOMINATOR_POLICY = "all_scheduled_slots_in_nonempty_reference_class"
METRICS = (
    ("false_positive_response", 0, "positive"),
    ("false_negative_response", 1, "negative"),
    ("benign_no_decision", 0, "no_decision"),
    ("fraud_no_decision", 1, "no_decision"),
)


def _recorded(counts: dict, outcome: str) -> int:
    if outcome == "no_decision":
        return counts["abstained"] + counts["error"] + counts["pending"]
    return counts[outcome]


def _contribution(case: dict, outcome: str, mode: str, lower: bool) -> int:
    before, after = case["baseline"], case["candidate"]
    difference = _recorded(after, outcome) - _recorded(before, outcome)
    if mode == "observed":
        return difference
    if outcome == "no_decision":
        # Pending is already counted as no decision. Completion can remove it
        # from either side, unlike a scored-positive or scored-negative count.
        return difference - after["pending"] if lower else difference + before["pending"]
    return difference - before["pending"] if lower else difference + after["pending"]


def _endpoint(required: list[dict], optional: list[dict], trials: int,
              outcome: str, mode: str, lower: bool) -> dict | None:
    numerator = sum(_contribution(case, outcome, mode, lower) for case in required)
    contributions = sorted(
        (_contribution(case, outcome, mode, lower) for case in optional), reverse=not lower,
    )
    best = None
    # For a fixed optional-case count the denominator is fixed and positive;
    # the ordered prefix optimizes its numerator. Exhaust all cardinalities.
    for selected in range(len(contributions) + 1):
        if selected:
            numerator += contributions[selected - 1]
        denominator = trials * (len(required) + selected)
        if not denominator:
            continue
        if best is None:
            better = True
        else:
            left = numerator * best["denominator"]
            right = best["numerator"] * denominator
            better = left < right if lower else left > right
        # Strict comparison retains the smallest denominator on a rational tie.
        if better:
            best = {"numerator": numerator, "denominator": denominator}
    return best


def _interval(lower: dict | None, upper: dict | None) -> dict:
    direction = (
        "undefined" if lower is None else
        "increased" if lower["numerator"] > 0 else
        "decreased" if upper["numerator"] < 0 else
        "unchanged" if lower["numerator"] == upper["numerator"] == 0 else
        "unresolved"
    )
    return {"lower": lower, "upper": upper, "direction": direction}


def compute_label_rates(cases: list[dict]) -> dict:
    """Return exact conditional rate-difference envelopes over admitted cases.

Input admission is identical to the existing five-field pure count workflow.
No source reads, model calls, floating-point optimizations or input mutation.
An absent class is undefined, never zero. Original labels are not constrained
by review agreement and their reported rate need not lie in the allowed bounds.
"""
    admitted = compute_label_sensitivity(cases)
    cases = admitted["cases"]
    trials = admitted["trials_per_record"]
    metrics = {}
    for name, reference, outcome in METRICS:
        required = [case for case in cases if case["allowed_labels"] == [reference]]
        optional = [case for case in cases if case["allowed_labels"] == [0, 1]]
        original_cases = [case for case in cases if case["original_label"] == reference]
        original = None
        if original_cases:
            original = {
                "numerator": sum(_contribution(case, outcome, "observed", True)
                                 for case in original_cases),
                "denominator": trials * len(original_cases),
            }
        presence = ("always_present" if required else
                    "sometimes_absent" if optional else "always_absent")
        metrics[name] = {
            "reference_label": reference, "outcome": outcome,
            "class_records": {"required": len(required), "optional": len(optional),
                              "excluded": len(cases) - len(required) - len(optional)},
            "class_presence": presence, "original": original,
            **{mode: _interval(
                _endpoint(required, optional, trials, outcome, mode, True),
                _endpoint(required, optional, trials, outcome, mode, False),
            ) for mode in ("observed", "completion")},
        }
    return {
        "schema": SCHEMA, "records": admitted["records"], "trials_per_record": trials,
        "total_observations_per_system": admitted["total_observations_per_system"],
        "denominator_policy": DENOMINATOR_POLICY, "metrics": metrics,
    }
