"""One private, relocatable copy of the exact inputs to a replication report.

The reviewer approves the whole file's digest independently. Its contents
cannot establish the history of individual approvals, participant identity
or whether a first attempt was omitted before collection.
"""

import hashlib
import json

from .pilot_replication import _document, _pin, _positive, _study, addendum_report

# 402 bounded source documents plus the result, even when JSON whitespace
# or backslashes require a second escape. No archive extraction or paths.
MAX_REVIEW_BYTES = 4 * 1024 * 1024
MAX_INTAKE_BYTES = 64 * 1024
_SCHEMA = "lure-pilot-review-v1"
_FIELDS = {"schema", "plan", "attempts", "cutoff", "supplements", "report"}


def _wire(doc: dict) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def _ordered(study) -> list[str]:
    return [raw.decode("utf-8") for _, (raw, _) in sorted(study.sources.items())]


def make_review(
    plan_raw: bytes, expected_sha256: str, attempts: list[tuple[bytes, str]], *,
    cutoff_raw: bytes | None = None, cutoff_sha256: str | None = None,
    supplements: list[tuple[bytes, str]] | None = None,
) -> bytes:
    """Validate each approved input and return the canonical *private* file."""
    raw, _ = _build(plan_raw, expected_sha256, attempts, cutoff_raw, cutoff_sha256, supplements)
    return raw


def _build(plan_raw, expected_sha256, attempts, cutoff_raw, cutoff_sha256, supplements):
    original = _study(plan_raw, expected_sha256, attempts)
    if cutoff_raw is None and cutoff_sha256 is None and supplements is None:
        result = original.summary
        extra = []
    elif cutoff_raw is not None and cutoff_sha256 is not None and supplements is not None:
        result = addendum_report(
            plan_raw, expected_sha256, attempts, cutoff_raw, cutoff_sha256, supplements,
        )
        extra = _ordered(_study(plan_raw, expected_sha256, supplements))
    else:
        raise ValueError("incomplete review inputs")
    payload = _wire({
        "schema": _SCHEMA, "plan": plan_raw.decode("utf-8"), "attempts": _ordered(original),
        "cutoff": None if cutoff_raw is None else cutoff_raw.decode("utf-8"),
        "supplements": extra, "report": _wire(result),
    }).encode("utf-8")
    if len(payload) > MAX_REVIEW_BYTES:
        raise ValueError("review exceeds size limit")
    return payload, result


def _member(text: str) -> tuple[bytes, str]:
    if type(text) is not str or not 0 < len(text) <= 4096:
        raise ValueError("invalid review member")
    raw = text.encode("utf-8")
    if len(raw) > 4096:
        raise ValueError("invalid review member")
    return raw, hashlib.sha256(raw).hexdigest()


def replay_review(raw: bytes, expected_sha256: str) -> dict:
    """Check the outer pin before parsing, then reconstruct the entire file."""
    _, result = _replay(raw, expected_sha256)
    return result


def _replay(raw: bytes, expected_sha256: str) -> tuple[dict, dict]:
    doc = _document(raw, expected_sha256, _FIELDS, _SCHEMA,
                    maximum=MAX_REVIEW_BYTES, max_nodes=435)
    for field in ("attempts", "supplements"):
        if type(doc[field]) is not list or len(doc[field]) > 200:
            raise ValueError("invalid review roster")
    plan = _member(doc["plan"])
    attempts = [_member(item) for item in doc["attempts"]]
    if doc["cutoff"] is None:
        if doc["supplements"]:
            raise ValueError("missing review cutoff")
        rebuilt, result = _build(*plan, attempts, None, None, None)
    else:
        cutoff, pin = _member(doc["cutoff"])
        rebuilt, result = _build(*plan, attempts, cutoff, pin,
                                 [_member(item) for item in doc["supplements"]])
    if rebuilt != raw:
        raise ValueError("review does not match original evidence")
    return doc, result


def _match_batch(records, originals):
    if type(records) is not list or len(records) != len(originals):
        raise ValueError("intake count mismatch")
    observed = {}
    for row in records:
        if type(row) is not dict or row.keys() != {"slot", "attempt_sha256"}:
            raise ValueError("invalid intake row")
        slot = _positive(row["slot"], 200)
        _pin(row["attempt_sha256"])
        if slot in observed:
            raise ValueError("duplicate intake row")
        observed[slot] = row["attempt_sha256"]
    # The review has already replayed with strict JSON, unique integer slots
    # and plan-bound originals. Compare the exact bytes, not reserialized rows.
    expected = {json.loads(text)["slot"]: _member(text)[1] for text in originals}
    if observed != expected:
        raise ValueError("intake evidence mismatch")


def check_intake(raw: bytes, expected_sha256: str, intake_raw: bytes, intake_sha256: str) -> dict:
    """Compare a review with a separately retained register, batch by batch.

    This cannot detect an omission common to both sources. Never derive the
    intake list from the review it is supposed to check.
    """
    register = _document(
        intake_raw, intake_sha256, {"schema", "plan_sha256", "attempts", "supplements"},
        "lure-pilot-intake-v1", maximum=MAX_INTAKE_BYTES, max_nodes=9 + 400 * 5,
    )
    doc, report = _replay(raw, expected_sha256)
    if register["plan_sha256"] != _member(doc["plan"])[1]:
        raise ValueError("intake plan mismatch")
    for field in ("attempts", "supplements"):
        _match_batch(register[field], doc[field])
    return {
        "schema": "lure-pilot-intake-check-v1", "matched": True,
        "attempts": len(doc["attempts"]), "supplements": len(doc["supplements"]),
        "report": report,
    }
