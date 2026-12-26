"""Paired referral changes for two fixed policies on one frozen cohort."""

from __future__ import annotations

from .finite_audit import _SCALE, _integer, upper_total

_FIELDS = {"population", "sample", "confirmed", "unresolved"}
_MAX_PROCESSED = 1_000_000


def _validate(group: dict, name: str) -> None:
    if type(group) is not dict or group.keys() != _FIELDS:
        raise ValueError(f"{name} requires population, sample, confirmed and unresolved")
    _integer(group["population"], 0, 1000, f"{name}.population")
    _integer(group["sample"], 0, group["population"], f"{name}.sample")
    _integer(group["confirmed"], 0, group["sample"], f"{name}.confirmed")
    _integer(group["unresolved"], 0, group["sample"] - group["confirmed"], f"{name}.unresolved")


def _fraud_bounds(group: dict, tail_bps: int) -> dict:
    population, sample = group["population"], group["sample"]
    if not sample:
        return {"low": 0, "high": population}
    # Unresolved cases are possible benign cases as well as possible fraud.
    possible_benign = sample - group["confirmed"]
    possible_fraud = group["confirmed"] + group["unresolved"]
    return {
        "low": population - upper_total(population, sample, possible_benign, tail_bps),
        "high": upper_total(population, sample, possible_fraud, tail_bps),
    }


def referral_shift(added: dict, removed: dict, *, both: int, neither: int,
                   confidence_bps: int = 9500) -> dict:
    """Bound candidate minus baseline changes in referrals and missed fraud.

    Each unique case has stable true status and two fixed binary decisions.
    Audit candidate-only and baseline-only referrals by fixed-size simple
    random sampling without replacement within each group. Final labels must
    be accurate; missing and disputed reviews are unresolved.
    """
    _integer(both, 0, _MAX_PROCESSED, "both")
    _integer(neither, 0, _MAX_PROCESSED, "neither")
    _integer(confidence_bps, 1, _SCALE - 4, "confidence_bps")
    _validate(added, "added")
    _validate(removed, "removed")
    changed = added["population"] + removed["population"]
    processed = both + neither + changed
    _integer(processed, 1, _MAX_PROCESSED, "processed")

    # Keep all four Bonferroni tails even for empty groups and censuses.
    # The two samples need not be independent.
    spend = (_SCALE - confidence_bps) // 4
    tail_bps = _SCALE - spend
    added_fraud = _fraud_bounds(added, tail_bps)
    removed_fraud = _fraud_bounds(removed, tail_bps)

    # Unchanged decisions cancel. Each extra fraud referral is one less miss.
    referrals = added["population"] - removed["population"]
    low = added_fraud["low"] - removed_fraud["high"]
    high = added_fraud["high"] - removed_fraud["low"]
    return {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": confidence_bps,
        "tail_confidence_bps": tail_bps,
        "coverage_floor_bps": _SCALE - 4 * spend,
        "both": both,
        "neither": neither,
        "processed": processed,
        "changed": changed,
        "added": {**added, "fraud": added_fraud},
        "removed": {**removed, "fraud": removed_fraud},
        "delta": {
            "referrals": referrals,
            "fraud_referred": {"low": low, "high": high},
            "legitimate_referred": {"low": referrals - high, "high": referrals - low},
            "missed_fraud": {"low": -high, "high": -low},
        },
    }
