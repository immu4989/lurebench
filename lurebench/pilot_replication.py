"""Account for a fixed roster of synthetic pilot attempts, including nonresponse.

This checks supplied records and their exact-byte pins. A reported verification
is not authenticated and does not demonstrate execution by independent teams.
"""

import hashlib
import json
import re
from dataclasses import dataclass

from .receipts import loads_strict_json

_STATES = ("verified", "setup_failed", "run_failed", "verification_failed", "stopped")
_PLAN = {"schema", "study_id", "slots", "target_seconds"}
_ATTEMPT = {"schema", "plan_sha256", "slot", "outcome", "elapsed_seconds", "manifest_sha256"}


def _pin(value: str) -> None:
    if type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("invalid replication digest")


def _document(raw: bytes, pin: str, fields: set, schema: str, *,
              maximum: int = 4096, max_nodes: int = 16) -> dict:
    _pin(pin)
    if (type(raw) is not bytes or not 0 < len(raw) <= maximum
            or hashlib.sha256(raw).hexdigest() != pin):
        raise ValueError("unapproved replication document")
    try:
        obj = loads_strict_json(raw, max_nodes=max_nodes)
    except ValueError:
        raise ValueError("invalid replication document") from None
    if type(obj) is not dict or obj.keys() != fields or obj["schema"] != schema:
        raise ValueError("unexpected replication fields")
    return obj


def _positive(value: int, limit: int) -> int:
    if type(value) is not int or not 1 <= value <= limit:
        raise ValueError("invalid replication count or duration")
    return value


def replication_report(
    plan_raw: bytes, expected_sha256: str, attempts: list[tuple[bytes, str]],
) -> dict:
    """Bound success and timely success on all planned slots, not just returns.

    Nonrespondents could have any outcome. Untimed verified attempts could
    meet or miss the target. A timed failed attempt never counts as a success.
    These are sharp finite-roster bounds, not confidence limits.
    """
    summary, _ = replication_accounting(plan_raw, expected_sha256, attempts)
    return summary


def replication_accounting(
    plan_raw: bytes, expected_sha256: str, attempts: list[tuple[bytes, str]],
) -> tuple[dict, dict]:
    """Return the aggregate and a separate, private coordinator follow-up list.

    Derive membership from the same validated records as the counts. A
    failure or stop is a response, not a request to rerun until successful.
    """
    study = _study(plan_raw, expected_sha256, attempts)
    return study.summary, study.followup


def addendum_report(
    plan_raw: bytes, expected_sha256: str, attempts: list[tuple[bytes, str]],
    cutoff_raw: bytes, cutoff_sha256: str, supplements: list[tuple[bytes, str]],
) -> dict:
    """Show what new evidence resolves without revising the original cutoff.

    An independently retained digest binds the *original* canonical report.
    A late return must be the original attempt, not a rerun. Neither timing
    nor first-attempt provenance can be established from these bytes alone.
    """
    _pin(cutoff_sha256)
    if (type(cutoff_raw) is not bytes or not 0 < len(cutoff_raw) <= 4096
            or hashlib.sha256(cutoff_raw).hexdigest() != cutoff_sha256):
        raise ValueError("unapproved replication cutoff")
    before = _study(plan_raw, expected_sha256, attempts)
    canonical = json.dumps(before.summary, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if cutoff_raw != (canonical + "\n").encode("utf-8"):
        raise ValueError("cannot reproduce replication cutoff")

    extra = _study(plan_raw, expected_sha256, supplements)
    if not extra.rows:
        raise ValueError("expected at least one supplement")
    times_supplied = 0
    for slot, new in extra.rows.items():
        old = before.rows.get(slot)
        if old is None:
            continue
        # No substitutions, retries or corrections of known durations. Require
        # equality of every other field, including the original manifest pin.
        if (old["outcome"] != "verified" or old["elapsed_seconds"] is not None
                or new["elapsed_seconds"] is None or {**new, "elapsed_seconds": None} != old):
            raise ValueError("cannot replace an original return")
        times_supplied += 1

    # Reuse the exact bytes for all unchanged slots and validate the complete
    # roster again to catch manifest reuse *between* the two batches.
    merged = {**before.sources, **extra.sources}
    after = replication_report(plan_raw, expected_sha256, list(merged.values()))
    return {
        "schema": "lure-pilot-addendum-v1",
        "cutoff_sha256": cutoff_sha256,
        "cutoff": before.summary,
        "supplemented": after,
        "late_returns": len(extra.rows) - times_supplied,
        "times_supplied": times_supplied,
    }


@dataclass(repr=False)
class _Study:
    """Keep private observations separate from the only publishable projection."""

    study_id: str
    rows: dict[int, dict]
    sources: dict[int, tuple[bytes, str]]
    manifests: set[str]
    summary: dict
    followup: dict


def _study(plan_raw: bytes, expected_sha256: str, attempts: list[tuple[bytes, str]]) -> _Study:
    plan = _document(plan_raw, expected_sha256, _PLAN, "lure-pilot-replication-plan-v1")
    if type(plan["study_id"]) is not str or not re.fullmatch("[0-9a-f]{32}", plan["study_id"]):
        raise ValueError("invalid study identifier")
    slots = _positive(plan["slots"], 200)
    target = _positive(plan["target_seconds"], 86_400)
    if type(attempts) is not list or len(attempts) > slots:
        raise ValueError("invalid replication roster")

    sources = {}
    rows = {}
    manifests = set()
    outcomes = dict.fromkeys(_STATES, 0)
    untimed = []
    timing = {"within_target": 0, "over_target": 0, "unknown": 0}
    for item in attempts:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("expected an attempt and its digest")
        raw, digest = item
        row = _document(raw, digest, _ATTEMPT, "lure-pilot-attempt-v1")
        slot = _positive(row["slot"], slots)
        status = row["outcome"]
        if (row["plan_sha256"] != expected_sha256 or slot in sources
                or type(status) is not str or status not in outcomes):
            raise ValueError("unexpected attempt or duplicate slot")
        elapsed = row["elapsed_seconds"]
        if elapsed is not None:
            _positive(elapsed, 604_800)
        manifest = row["manifest_sha256"]
        if status == "verified":
            _pin(manifest)
            if manifest in manifests:
                raise ValueError("multiple attempts reused the same pilot manifest")
            manifests.add(manifest)
            if elapsed is None:
                untimed.append(slot)
            else:
                timing["within_target" if elapsed <= target else "over_target"] += 1
        elif manifest is not None:
            raise ValueError("only verified outcomes may bind a manifest")
        outcomes[status] += 1
        sources[slot] = item
        rows[slot] = row

    # Numeric slot order makes collection order irrelevant while retaining
    # a binding to the exact admitted bytes, even for identical count totals.
    evidence = hashlib.sha256()
    for slot, (_, digest) in sorted(sources.items()):
        evidence.update(f"{slot}:{digest}\n".encode("ascii"))
    missing_slots = [slot for slot in range(1, slots + 1) if slot not in sources]
    missing = len(missing_slots)
    timing["unknown"] = len(untimed)
    verified, within = outcomes["verified"], timing["within_target"]
    summary = {
        "schema": "lure-pilot-replication-v1",
        "plan_sha256": expected_sha256,
        "evidence_sha256": evidence.hexdigest(),
        "slots": slots,
        "target_seconds": target,
        "reported": len(sources),
        "missing": missing,
        "outcomes": outcomes,
        "verified_timing": timing,
        "possible_verified": {"low": verified, "high": verified + missing},
        "possible_within_target": {"low": within, "high": within + timing["unknown"] + missing},
    }
    followup = {
        "schema": "lure-pilot-followup-v1",
        "plan_sha256": expected_sha256,
        "evidence_sha256": summary["evidence_sha256"],
        "missing_slots": missing_slots,
        "untimed_verified_slots": sorted(untimed),
    }
    return _Study(plan["study_id"], rows, sources, manifests, summary, followup)
