"""Compare two registered synthetic pilot revisions on explicitly matched slots.

The assignments and revision identifiers are declarations. They cannot
establish who ran an attempt, the executable used or the actual run order.
"""

from .pilot_replication import _document, _pin, _positive, _study

_PINS = {"baseline_plan_sha256", "candidate_plan_sha256",
         "baseline_revision_sha256", "candidate_revision_sha256"}
_PAIRING = {"schema", "pairs", *_PINS}


def _assignments(pairs, slots):
    """Both slot columns must be permutations of the entire planned roster."""
    if type(pairs) is not list or len(pairs) != slots:
        raise ValueError("expected a complete pairing")
    baseline, candidate = set(), set()
    first = {"baseline": 0, "candidate": 0}
    for row in pairs:
        if type(row) is not dict or row.keys() != {"baseline_slot", "candidate_slot", "first"}:
            raise ValueError("unexpected pairing fields")
        baseline.add(_positive(row["baseline_slot"], slots))
        candidate.add(_positive(row["candidate_slot"], slots))
        if type(row["first"]) is not str or row["first"] not in first:
            raise ValueError("expected a planned first revision")
        first[row["first"]] += 1
    if len(baseline) != slots or len(candidate) != slots:
        raise ValueError("expected one-to-one slot matching")
    return first


def _state(row: dict | None, deadline: int | None) -> bool | None:
    if row is None:
        return None
    if row["outcome"] != "verified":
        return False
    if deadline is None:
        return True
    elapsed = row["elapsed_seconds"]
    return None if elapsed is None else elapsed <= deadline


def _metric(matched, deadline):
    gains = losses = possible_gains = possible_losses = 0
    both = neither = unresolved = 0
    for left, right in matched:
        a, b = _state(left, deadline), _state(right, deadline)
        gains += a is False and b is True
        losses += a is True and b is False
        possible_gains += a is not True and b is not False
        possible_losses += a is not False and b is not True
        both += a is True and b is True
        neither += a is False and b is False
        unresolved += a is None or b is None
    # Resolving unknowns against the candidate realizes every possible
    # loss and only forced gains. Reverse that choice for the upper bound.
    # The bijection guarantees that no slot is resolved twice.
    return {
        "gains": {"low": gains, "high": possible_gains},
        "losses": {"low": losses, "high": possible_losses},
        "change": {"low": gains - possible_losses, "high": possible_gains - losses},
        "both": both, "neither": neither, "unresolved": unresolved,
    }


def comparison_report(
    pairing_raw: bytes, expected_sha256: str,
    baseline_plan_raw: bytes, candidate_plan_raw: bytes,
    baseline_attempts: list[tuple[bytes, str]], candidate_attempts: list[tuple[bytes, str]],
) -> dict:
    """Return sharp marginal counts, not simultaneous intervals or causal effects."""
    pairing = _document(pairing_raw, expected_sha256, _PAIRING, "lure-pilot-pairing-v1",
                        maximum=32_768, max_nodes=1_500)
    for key in _PINS:
        _pin(pairing[key])
    if len({pairing[key] for key in _PINS}) != len(_PINS):
        raise ValueError("expected distinct revision and plan digests")
    a = _study(baseline_plan_raw, pairing["baseline_plan_sha256"], baseline_attempts)
    b = _study(candidate_plan_raw, pairing["candidate_plan_sha256"], candidate_attempts)
    slots, target = a.summary["slots"], a.summary["target_seconds"]
    if (a.study_id == b.study_id or slots != b.summary["slots"]
            or target != b.summary["target_seconds"] or a.manifests & b.manifests):
        raise ValueError("incompatible replication studies or reused evidence")
    first = _assignments(pairing["pairs"], slots)
    matched = [(a.rows.get(pair["baseline_slot"]), b.rows.get(pair["candidate_slot"]))
               for pair in pairing["pairs"]]
    return {
        "schema": "lure-pilot-comparison-v1", "pairing_sha256": expected_sha256,
        "slots": slots, "target_seconds": target, "planned_first": first,
        "baseline": a.summary, "candidate": b.summary,
        "verified": _metric(matched, None), "within_target": _metric(matched, target),
    }
