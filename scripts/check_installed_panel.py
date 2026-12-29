"""Exercise installed panel comparison/reproduction using standard-library fixtures.

Run outside the checkout with ``python -I -S`` after installing a trusted local
wheel into --installed-root. No providers, model libraries, or external network
are used. Unix lifecycle checks bind sockets only in owned temporary directories.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.abc
import io
import json
import math
import stat
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


class ForbidOptionalImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".", 1)[0] in {
            "torch", "transformers", "sklearn", "numpy", "joblib", "pickle",
            "openai", "anthropic", "huggingface_hub", "httpx", "requests",
            "binoculars", "accelerate", "inspect_ai", "scipy",
        }:
            raise ImportError("optional dependency forbidden in installed panel check")
        return None


def _check_command_guide(command):
    guide = command(["commands", "--json"], 0)
    names = {row["name"] for row in guide["commands"]}
    if (guide["schema"] != "lure-command-guide-v1" or guide["tool"] != "lurebench"
            or not {"commands", "referral-shift", "review-delay", "payment-exposure",
                    "pilot-replication", "pilot-review", "pilot-comparison"} <= names):
        raise ValueError("installed command guide lost its identity or entries")
    matches = command(["commands", "--find", "audit missed fraud", "--json"], 0)
    found = {row["name"] for row in matches["commands"]}
    if "audit-bound" not in found or not found < names:
        raise ValueError("installed command guide lost task search")


def _check_shift_plan(command):
    # At capacity, one unresolved and two unsampled cases still span three counts.
    args = ["plan-referral-shift", "--added", "3", "2", "1", "--removed", "2", "1", "0"]
    for target, status in ((3, 0), (2, 1)):
        if command([*args, "--max-width", str(target)], status) != {
            "schema": "lurebench-referral-shift-plan-v1",
            "confidence_bps": 9500, "tail_confidence_bps": 9875,
            "max_width": target, "feasible": status == 0, "total_sample": 3, "worst_width": 3,
            "added": {"population": 3, "capacity": 2, "reserve": 1,
                      "sample": 2, "worst_width": 2},
            "removed": {"population": 2, "capacity": 1, "reserve": 0,
                        "sample": 1, "worst_width": 1},
        }:
            raise ValueError("installed referral shift planner lost the capacity-limited width")


def _check_payment_exposure(command, work):
    path = work.resolve() / "payment-cells.json"
    table = {"schema": "lure-payment-cells-v1", "cells": [
        {"baseline": "not_referred", "candidate": "referred", "label": "fraud",
         "payments": 2, "usd_cents": 3000},
        {"baseline": "referred", "candidate": "not_referred", "label": "fraud",
         "payments": 1, "usd_cents": 50000},
    ]}
    raw = (json.dumps(table, sort_keys=True, separators=(",", ":")) + "\n").encode()
    path.write_bytes(raw)
    args = ["payment-exposure", str(path)]
    report = command([*args, "--expected-sha256", hashlib.sha256(raw).hexdigest(),
                      "--missed-change", "-1"], 0)
    change = {"payments": {"low": -1, "high": -1}, "usd_cents": {"low": 47000, "high": 47000}}
    if (report["schema"] != "lure-payment-exposure-v1"
            or report["tradeoff"]["basis"] != "cells"
            or report["tradeoff"]["usd_cents"] != change["usd_cents"]
            or not report["tradeoff"]["fewer_misses_more_value_possible"]
            or report["total"] != {"payments": 3, "usd_cents": 53000}
            or report["change"]["missed_fraud"] != change):
        raise ValueError("installed payment exposure lost opposite count and face-value changes")

    # The same unresolved payment is missed by both policies or neither, so it cancels.
    table["cells"].append({"baseline": "not_referred", "candidate": "not_referred",
                           "label": "unresolved", "payments": 1, "usd_cents": 100})
    path.write_text(json.dumps(table))
    uncertain = command(args, 0)
    if (uncertain["baseline"]["missed_fraud"]["payments"] != {"low": 2, "high": 3}
            or uncertain["candidate"]["missed_fraud"]["payments"] != {"low": 1, "high": 2}
            or uncertain["change"]["missed_fraud"] != change):
        raise ValueError("installed payment exposure lost shared-label cancellation")

    # The width-two row wins on count. For cents, compare (2000, 2000, 2000)
    # with (5998, 1, 1), where the second review removes 2 * 500 instead.
    table["cells"].extend([
        {"baseline": "not_referred", "candidate": "referred", "label": "unresolved",
         "payments": 3, "usd_cents": 6000},
        {"baseline": "unknown", "candidate": "unknown", "label": "fraud",
         "payments": 1, "usd_cents": 500},
    ])
    path.write_text(json.dumps(table))
    paired = [*args, "--missed-change", "-1"]
    original = command(paired, 0)
    with contextlib.redirect_stderr(io.StringIO()) as errors:
        reviewed = command([*paired, "--review-budget", "2"], 0)
        burdened = command([*paired, "--review-budget", "2", "--include-burden"], 0)
    review = {
        "schema": "lure-payment-review-v1", "basis": "cells",
        "budget": 2, "informative": 4, "selected": 2,
        "initial_width": {"payments": 5, "usd_cents": 7000},
        "best_reduction": {"payments": {"low": 3, "high": 3},
                           "usd_cents": {"low": 4000, "high": 6998}},
        "remaining_width": {"payments": {"low": 2, "high": 2},
                            "usd_cents": {"low": 2, "high": 3000}},
    }
    if (errors.getvalue() or path.name in json.dumps(reviewed) or "review" in original
            or reviewed != {**original, "review": review}):
        raise ValueError("installed payment review changed aggregate bounds or privacy")

    # At -1 the unknown decisions can offset at most one new fraud referral.
    # That payment can carry 5998 cents, leaving two one-cent benign referrals.
    burden = {
        "schema": "lure-payment-burden-v1", "basis": "cells",
        "missed_change": -1, "feasible": True,
        "benign_referred": {"payments": {"low": 2, "high": 3},
                            "usd_cents": {"low": 2, "high": 6000}},
    }
    if "burden" in reviewed or burdened != {**reviewed, "burden": burden}:
        raise ValueError("installed payment burden changed the aggregate bounds or report")


def _check_payment_followup(command, work):
    # Learning only the baseline halves the width without completing either review.
    before = {"baseline": "unknown", "candidate": "unknown", "label": "fraud"}
    after = {**before, "baseline": "referred"}
    amount = {"payments": 2, "usd_cents": 7000}

    def cells_pin(state):
        table = {"schema": "lure-payment-cells-v1", "cells": [{**state, **amount}]}
        raw = (json.dumps(table, sort_keys=True, separators=(",", ":")) + "\n").encode()
        return hashlib.sha256(raw).hexdigest()

    changes = {"schema": "lure-payment-changes-v1", "budget": 2, "changes": [
        {"before": before, "after": after, "selected": True, **amount},
    ]}
    private_id = "6" * 32  # Only the private filename can contain an ID.
    path = work.resolve() / f"{private_id}.json"
    path.touch(mode=0o600, exist_ok=False)
    raw = json.dumps(changes).encode()
    path.write_bytes(raw)
    old_pin, new_pin = cells_pin(before), cells_pin(after)
    with contextlib.redirect_stderr(io.StringIO()) as errors:
        report = command(["payment-followup", str(path),
                          "--expected-sha256", hashlib.sha256(raw).hexdigest(),
                          "--before-cells-sha256", old_pin, "--after-cells-sha256", new_pin], 0)
    if errors.getvalue() or private_id in json.dumps(report) or report != {
        "schema": "lure-payment-followup-v1", "budget": 2, "total": 2,
        "selected": 2, "completed": 0, "partial": 2, "unchanged": 0,
        "before_cells_sha256": old_pin, "after_cells_sha256": new_pin,
        "before": {"payments": {"low": -2, "high": 2}, "usd_cents": {"low": -7000, "high": 7000}},
        "after": {"payments": {"low": 0, "high": 2}, "usd_cents": {"low": 0, "high": 7000}},
        "planned_reduction": {"payments": 4, "usd_cents": 14000},
        "observed_reduction": amount,
    }:
        raise ValueError("installed payment follow-up lost partial progress or privacy")


def _pilot_io(main, work):
    def encode(data):
        return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()

    def pinned(name, data):
        path = work / name
        path.touch(mode=0o600, exist_ok=False)
        raw = encode(data)
        path.write_bytes(raw)
        return str(path), hashlib.sha256(raw).hexdigest()

    def invoke(argv):
        errors = io.StringIO()
        with io.TextIOWrapper(io.BytesIO(), encoding="utf-8", write_through=True) as output:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = main(argv)
            return status, output.buffer.getvalue(), errors.getvalue()

    return encode, pinned, invoke


def _check_pilot_replication(main, work):
    sources = work / "pilot-sources"
    sources.mkdir(mode=0o700)
    encode, pinned, invoke = _pilot_io(main, sources)

    def check_private(path, expected, *, maximum=4096):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1 or info.st_size > maximum):
            raise ValueError("installed pilot output violated private file requirements")
        raw = path.read_bytes()
        if raw != encode(expected):
            raise ValueError("installed private pilot output lost exact evidence")
        return raw

    plan, pin = pinned("pilot-plan.json", {
        "schema": "lure-pilot-replication-plan-v1", "study_id": "a" * 32,
        "slots": 10, "target_seconds": 60,
    })

    def record(slot, outcome, elapsed):
        return {
            "schema": "lure-pilot-attempt-v1", "plan_sha256": pin, "slot": slot,
            "outcome": outcome, "elapsed_seconds": elapsed,
            "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
        }

    def evidence_pin(digests):
        rows = "".join(f"{slot}:{digests[slot]}\n" for slot in sorted(digests))
        return hashlib.sha256(rows.encode()).hexdigest()

    # Bind evidence in numeric slot order, then submit in reverse order.
    attempts, evidence = [], {}
    for slot, outcome, elapsed in (
        (1, "setup_failed", 1), (2, "verified", 60), (3, "run_failed", None),
        (4, "verification_failed", 30), (6, "stopped", None),
        (8, "verified", 61), (10, "verified", None),
    ):
        path, digest = pinned(f"pilot-attempt-{slot}.json", record(slot, outcome, elapsed))
        attempts.append(["--attempt", path, digest])
        evidence[slot] = digest

    # Three missing slots can add successes; only timing can change for slot 10.
    expected = {
        "schema": "lure-pilot-replication-v1", "plan_sha256": pin,
        "evidence_sha256": evidence_pin(evidence),
        "slots": 10, "target_seconds": 60, "reported": 7, "missing": 3,
        "outcomes": {"verified": 3, "setup_failed": 1, "run_failed": 1,
                     "verification_failed": 1, "stopped": 1},
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 1},
        "possible_verified": {"low": 3, "high": 6},
        "possible_within_target": {"low": 1, "high": 5},
    }
    summary, cutoff_pin = pinned("pilot-summary.json", expected)
    canonical = Path(summary).read_bytes()
    without_setup = ["pilot-replication", plan, "--expected-sha256", pin]
    for attempt in reversed(attempts[1:]):
        without_setup.extend(attempt)
    args = [*without_setup, *attempts[0]]

    verify = ["--verify", summary]
    success = (0, canonical, "")
    if invoke(args) != success or invoke([*args, *verify]) != success:
        raise ValueError("installed pilot replication lost evidence, bounds or exact replay")
    rejected = (2, b"", "! Cannot verify pilot replication. Check files and digests.\n")
    if invoke([*args, *attempts[2]]) != rejected:
        raise ValueError("installed pilot replication did not privately reject a duplicate slot")
    if invoke([*args[:-1], "0" * 64]) != rejected:
        raise ValueError("installed pilot replication did not privately reject a wrong attempt pin")
    if invoke([*without_setup, *verify]) != rejected:
        raise ValueError("installed pilot replication did not reject replay without a setup failure")

    # Slot 5 reports a failure; slot 10 supplies only its missing duration.
    late, late_pin = pinned("pilot-late.json", record(5, "run_failed", None))
    timed = record(10, "verified", 121)
    timed_path, timed_pin = pinned("pilot-timed.json", timed)
    addendum = {
        "schema": "lure-pilot-addendum-v1", "cutoff_sha256": cutoff_pin, "cutoff": expected,
        "late_returns": 1, "times_supplied": 1,
        "supplemented": {
            **expected, "reported": 8, "missing": 2,
            "evidence_sha256": evidence_pin({**evidence, 5: late_pin, 10: timed_pin}),
            "outcomes": {**expected["outcomes"], "run_failed": 2},
            "verified_timing": {"within_target": 1, "over_target": 2, "unknown": 0},
            "possible_verified": {"low": 3, "high": 5},
            "possible_within_target": {"low": 1, "high": 3},
        },
    }
    saved, _ = pinned("pilot-addendum.json", addendum)
    late_only = [*args, "--cutoff", summary, cutoff_pin, "--supplement", late, late_pin]
    update = [*late_only, "--supplement", timed_path, timed_pin]
    updated = (0, encode(addendum), "")
    if invoke(update) != updated or invoke([*update, "--verify", saved]) != updated:
        raise ValueError("installed pilot addendum lost cutoff, updated bounds or exact replay")
    if invoke([*late_only, "--verify", saved]) != rejected:
        raise ValueError("installed pilot addendum replay missed a withheld duration")

    # No --verify constraint: only the substituted manifest makes this invalid.
    replacement = pinned("pilot-replacement.json", {**timed, "manifest_sha256": "f" * 64})
    if invoke([*late_only, "--supplement", *replacement]) != rejected:
        raise ValueError("installed pilot addendum did not privately reject a replacement manifest")

    # Untimed failures and stops are returns, not requests for a verification time.
    private = {
        "schema": "lure-pilot-followup-v1", "plan_sha256": pin,
        "evidence_sha256": expected["evidence_sha256"],
        "missing_slots": [5, 7, 9], "untimed_verified_slots": [10],
    }
    followup = work / "pilot-followup.json"
    write = ["--followup-out", str(followup)]
    replay = ["--verify-followup", str(followup)]
    if invoke([*without_setup, *verify, *write]) != rejected or followup.exists():
        raise ValueError("installed pilot released follow-up despite a summary mismatch")
    if invoke([*args, *verify, *write]) != success:
        raise ValueError("installed pilot follow-up changed the aggregate output")
    check_private(followup, private)
    if invoke([*args, *replay]) != success or invoke([*args, *verify, *replay]) != success:
        raise ValueError("installed pilot follow-up did not replay the unchanged summary")
    if invoke([*without_setup, *replay]) != rejected:
        raise ValueError("installed pilot follow-up missed a withheld setup failure")
    if invoke([*without_setup, *write]) != rejected:
        raise ValueError("installed pilot allowed replacement of a private follow-up")
    check_private(followup, private)

    # Without a saved reference, withholding the failure makes slot 1 missing.
    withheld = work / "pilot-withheld.json"
    fewer = {
        **expected, "reported": 6, "missing": 4,
        "evidence_sha256": evidence_pin({s: d for s, d in evidence.items() if s != 1}),
        "outcomes": {**expected["outcomes"], "setup_failed": 0},
        "possible_verified": {"low": 3, "high": 7},
        "possible_within_target": {"low": 1, "high": 6},
    }
    if invoke([*without_setup, "--followup-out", str(withheld)]) != (0, encode(fewer), ""):
        raise ValueError("installed pilot did not widen bounds for a withheld setup failure")
    check_private(withheld, {
        **private, "evidence_sha256": fewer["evidence_sha256"], "missing_slots": [1, 5, 7, 9],
    })

    # A matching summary cannot excuse swapped membership or even a missing final LF.
    changed, _ = pinned("pilot-mismatch.json", {
        **private, "missing_slots": [5, 7, 10], "untimed_verified_slots": [9],
    })
    if invoke([*args, *verify, "--verify-followup", changed]) != rejected:
        raise ValueError("installed pilot accepted different slots with the same counts")
    Path(changed).write_bytes(encode(private).removesuffix(b"\n"))
    if invoke([*args, "--verify-followup", changed]) != rejected:
        raise ValueError("installed pilot accepted noncanonical private follow-up bytes")

    def export_review(name, argv, result, supplements=()):
        review = sources / "review.json"
        if invoke([*argv, "--review-out", str(review)]) != result:
            raise ValueError("installed pilot review export changed the public report")
        raw = check_private(review, {
            "schema": "lure-pilot-review-v1", "plan": Path(plan).read_bytes().decode(),
            "attempts": [Path(path).read_bytes().decode() for _, path, _ in attempts],
            "cutoff": canonical.decode() if supplements else None,
            "supplements": [Path(path).read_bytes().decode() for path in supplements],
            "report": result[1].decode(),
        }, maximum=4 * 1024 * 1024)
        digest = hashlib.sha256(raw).hexdigest()
        return str(review.rename(work / name)), digest

    # Pin the desk's source rows before review assembly, in a different supplement order.
    _, pin_intake, _ = _pilot_io(main, work)
    intake = {
        "schema": "lure-pilot-intake-v1", "plan_sha256": pin,
        "attempts": [{"slot": s, "attempt_sha256": d} for s, d in evidence.items()],
        "supplements": [{"slot": 10, "attempt_sha256": timed_pin},
                        {"slot": 5, "attempt_sha256": late_pin}],
    }
    complete = pin_intake("intake.json", intake)
    omitted = pin_intake("omitted.json", {**intake, "attempts": intake["attempts"][1:]})
    original, original_pin = export_review("original.json", args, success)
    revised, revised_pin = export_review("revised.json", [*update, "--verify", saved],
                                         updated, (late, timed_path))
    sources.rename(work / "offline")
    for path, digest, result in ((original, original_pin, success), (revised, revised_pin, updated)):
        if invoke(["pilot-review", path, "--expected-sha256", digest]) != result:
            raise ValueError("installed pilot review did not replay without the sources")
    review_error = (2, b"", "! Cannot verify pilot review. Check file and digest.\n")
    if invoke(["pilot-review", revised, "--expected-sha256", original_pin]) != review_error:
        raise ValueError("installed pilot review did not privately reject a stale pin")
    reconcile = ["pilot-review", revised, "--expected-sha256", revised_pin, "--intake"]
    matched = {
        "schema": "lure-pilot-intake-check-v1", "matched": True,
        "attempts": 7, "supplements": 2, "report": addendum,
    }
    if invoke([*reconcile, *complete]) != (0, encode(matched), ""):
        raise ValueError("installed pilot review did not match the source register")
    if invoke([*reconcile, *omitted]) != review_error:
        raise ValueError("installed pilot review did not privately reject an omitted setup failure")


def _check_pilot_comparison(main, work):
    encode, pinned, invoke = _pilot_io(main, work)
    plan = {"schema": "lure-pilot-replication-plan-v1", "slots": 6, "target_seconds": 60}
    baseline, a_pin = pinned("baseline.json", {**plan, "study_id": "a" * 32})
    candidate, b_pin = pinned("candidate.json", {**plan, "study_id": "b" * 32})
    # In baseline order, candidate slots are 2, 3, 4, 5, 6, 1. Equal-slot
    # matching would turn the first loss and first gain into both and neither.
    pairing, pin = pinned("pairing.json", {
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": a_pin, "candidate_plan_sha256": b_pin,
        "baseline_revision_sha256": "c" * 64, "candidate_revision_sha256": "d" * 64,
        "pairs": [
            {"baseline_slot": a, "candidate_slot": b, "first": first}
            for a, b, first in (
                (4, 5, "candidate"), (1, 2, "baseline"), (3, 4, "baseline"),
                (6, 1, "baseline"), (5, 6, "candidate"), (2, 3, "baseline"),
            )
        ],
    })
    args = ["pilot-comparison", pairing, "--expected-sha256", pin,
            "--baseline-plan", baseline, "--candidate-plan", candidate]

    def attempts(arm, plan_pin, rows):
        evidence = hashlib.sha256()
        for slot, outcome, elapsed, manifest in rows:
            path, digest = pinned(f"{arm}-{slot}.json", {
                "schema": "lure-pilot-attempt-v1", "plan_sha256": plan_pin, "slot": slot,
                "outcome": outcome, "elapsed_seconds": elapsed, "manifest_sha256": manifest,
            })
            args.extend([f"--{arm}-attempt", path, digest])
            evidence.update(f"{slot}:{digest}\n".encode())
        return evidence.hexdigest()

    a_evidence = attempts("baseline", a_pin, (
        (1, "verified", 60, "1" * 64), (2, "setup_failed", 5, None),
        (3, "run_failed", None, None), (4, "verified", 55, "4" * 64),
        (5, "verified", 45, "5" * 64), (6, "verified", None, "6" * 64),
    ))
    b_evidence = attempts("candidate", b_pin, (
        (1, "verified", 40, "7" * 64), (2, "verification_failed", 3, None),
        (3, "verified", 55, "8" * 64), (4, "verified", 60, "9" * 64),
    ))
    common = {"schema": "lure-pilot-replication-v1", "slots": 6, "target_seconds": 60}
    expected = {
        "schema": "lure-pilot-comparison-v1", "pairing_sha256": pin,
        "slots": 6, "target_seconds": 60, "planned_first": {"baseline": 4, "candidate": 2},
        "baseline": {
            **common, "plan_sha256": a_pin, "evidence_sha256": a_evidence,
            "reported": 6, "missing": 0,
            "outcomes": {"verified": 4, "setup_failed": 1, "run_failed": 1,
                         "verification_failed": 0, "stopped": 0},
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 1},
            "possible_verified": {"low": 4, "high": 4},
            "possible_within_target": {"low": 3, "high": 4},
        },
        "candidate": {
            **common, "plan_sha256": b_pin, "evidence_sha256": b_evidence,
            "reported": 4, "missing": 2,
            "outcomes": {"verified": 3, "setup_failed": 0, "run_failed": 0,
                         "verification_failed": 1, "stopped": 0},
            "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 0},
            "possible_verified": {"low": 3, "high": 5},
            "possible_within_target": {"low": 3, "high": 5},
        },
        "verified": {
            "gains": {"low": 2, "high": 2}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 1}, "both": 1, "neither": 0, "unresolved": 2,
        },
        "within_target": {
            "gains": {"low": 2, "high": 3}, "losses": {"low": 1, "high": 3},
            "change": {"low": -1, "high": 2}, "both": 0, "neither": 0, "unresolved": 3,
        },
    }
    summary, _ = pinned("comparison.json", expected)
    verify = ["--verify", summary]
    success = (0, encode(expected), "")
    if invoke(args) != success or invoke([*args, *verify]) != success:
        raise ValueError("installed pilot comparison lost matched bounds or exact replay")
    rejected = (2, b"", "! Cannot verify pilot comparison. Check files and digests.\n")
    if invoke([*args[:-3], *verify]) != rejected:
        raise ValueError("installed pilot comparison replay missed a withheld candidate return")
    Path(summary).write_bytes(encode(expected).removesuffix(b"\n"))
    if invoke([*args, *verify]) != rejected:
        raise ValueError("installed pilot comparison accepted noncanonical summary bytes")

    # Replace (not duplicate) the last return, with a valid pin and no replay
    # constraint. Only the manifest shared with baseline slot 1 is invalid.
    reused = pinned("reused.json", {
        **json.loads(Path(args[-2]).read_bytes()), "manifest_sha256": "1" * 64,
    })
    if invoke([*args[:-2], *reused]) != rejected:
        raise ValueError("installed pilot comparison did not privately reject a reused manifest")


def _check_private_assignments(command, work, dataset, evidence_path, root):
    directory = work / "assignments"
    receipt = command([
        "prepare-label-assignments", "--dataset", str(dataset),
        "--reviewer", "synthetic-reviewer-a", "--reviewer", "synthetic-reviewer-b",
        "--rubric", "synthetic-installed-check", "--out", str(directory),
        "--include-private-source",
    ], 0)
    for kind in ("assignment", "response"):
        schema = root / f"lurebench/spec/label-{kind}-v1.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {
            "const": f"lurebench-label-{kind}-v1",
        }:
            raise ValueError("installed label workflow schema missing")
    seen = set()
    for slot in ("first", "second"):
        raw = (directory / f"{slot}.json").read_bytes()
        packet = json.loads(raw)
        if (set(packet) != {"schema", "task", "rubric", "records"}
                or hashlib.sha256(raw).hexdigest() != receipt[f"{slot}_sha256"]):
            raise ValueError("incorrect installed assignment receipt or fields")
        for row in packet["records"]:
            if set(row) != {"token", "text"} or row["token"] in seen:
                raise ValueError("unexpected assignment field or reused token")
            seen.add(row["token"])
    if len(seen) != 4:
        raise ValueError("incomplete installed assignment coverage")
    common = [
        "--dataset", str(dataset), "--coordinator", str(directory / "coordinator.json"),
        "--expected-coordinator-sha256", receipt["coordinator_sha256"],
        "--first", str(directory / "first-response.json"),
        "--second", str(directory / "second-response.json"),
    ]
    merged = work / "reconstructed-unreviewed.json"
    result = command(["merge-label-responses", *common, "--out", str(merged)], 0)
    if result["coverage"]["unreviewed"] != 2 or merged.read_bytes() != evidence_path.read_bytes():
        raise ValueError("blank assignment responses changed existing evidence semantics")
    checked = command(["verify-label-responses", *common, "--evidence", str(merged)], 0)
    if not checked["matches_replay"]:
        raise ValueError("installed assignment evidence did not replay")


def _check_relocated_label_review(command, bundle: Path, kind: str, receipt: dict) -> None:
    def snapshot():
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in bundle.iterdir()}

    def verify(status):
        before = snapshot()
        result = command(["verify-label-review", "--kind", kind, "--bundle", str(bundle)], status)
        if snapshot() != before:
            raise ValueError(f"installed {kind} review verification modified retained files")
        if (result["schema"] != "lurebench-label-review-verification-v1"
                or result["kind"] != kind or result["records"] != 2
                or result["trials_per_record"] != 3):
            raise ValueError(f"installed {kind} review lost its replay metadata")
        return result

    verified = verify(0)
    if (verified["matches_replay"] is not True or verified["manifest_matches"] is not True
            or verified["report_matches"] is not True
            or verified["manifest_sha256"] != receipt["manifest_sha256"]):
        raise ValueError(f"installed {kind} review did not reproduce after relocation")
    for name in ("report.json", "manifest.json"):
        path = bundle / name
        original = path.read_bytes()
        path.write_bytes(b"{")
        mismatch = verify(1)
        if (mismatch["matches_replay"] is not False or mismatch["manifest_matches"] is not False
                or mismatch["report_matches"] is not (name == "manifest.json")):
            raise ValueError(f"installed {kind} review misclassified malformed {name}")
        path.write_bytes(original)


def check(root: Path) -> None:
    root = root.resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    if Path.cwd().resolve().is_relative_to(checkout) or root == checkout:
        raise ValueError("run against an installed wheel outside the checkout")
    if any(name == "lurebench" or name.startswith("lurebench.") for name in sys.modules):
        raise ValueError("fresh interpreter required")
    sys.meta_path.insert(0, ForbidOptionalImports())
    sys.path.insert(0, str(root))
    from lurebench import audit, cli, leaderboard
    from lurebench.boundary_container import BoundaryContainerMonitor
    from lurebench.calibration import (
        DetectorBinding,
        binomial_cdf,
        build_policy,
        clopper_pearson_upper,
        validate_calibration_configuration,
        validate_calibration_records,
    )
    from lurebench.cli import main
    from lurebench.conformance import run_conformance_suite
    from lurebench.container_lifecycle import OWNER_LABEL
    from lurebench.crossgen import cross_generator_provenance
    from lurebench.detectors.binoculars import BinocularsDetector
    from lurebench.detectors.cache import CachedDetector
    from lurebench.detectors.container import ContainerDetector
    from lurebench.detectors.llama_guard import LlamaGuardDetector
    from lurebench.detectors.moderation import CATEGORIES, OpenAIModerationDetector
    from lurebench.detectors.tfidf import TfidfLogisticDetector
    from lurebench.diskcache import CacheReadError
    from lurebench.harness import collect_scores, run
    from lurebench.permit import build_permit_request
    from lurebench.receipts import loads_strict_json
    from lurebench.runtime import RuntimePDP, build_runtime_request, default_runtime_profile
    from lurebench.runtime_service import (
        RuntimeDecisionApplication,
        RuntimeDecisionBusy,
        RuntimeDecisionExhausted,
        RuntimeDecisionUnavailable,
        _Handler,
        _TCPHTTPServer,
        _UnixHTTPServer,
    )
    from lurebench.schema import Lure, save_jsonl

    class HoldoutRecorder:
        trained = []

        @classmethod
        def train(cls, records, task):
            instance = cls()
            instance.train_records, instance.test_records = list(records), []
            cls.trained.append(instance)
            return instance

        def score(self, record):
            self.test_records.append(record)
            return .5

    holdout_records = []
    for i in range(100):
        holdout_records.append(Lure(id=f"h{i}", text=f"synthetic human {i}", label=1,
                                   source="human", typology="phishing"))
        for generator in ("A", "B"):
            holdout_records.append(Lure(
                id=f"{generator}{i}", text=f"synthetic {generator} {i}", label=1,
                source="ai", typology="phishing", generator=generator,
                meta={"rewrite_of": f"h{i}"},
            ))
    observed_folds = cross_generator_provenance(holdout_records, detector_cls=HoldoutRecorder)
    if any(fold.overlapping_normalized_texts for fold in observed_folds):
        raise ValueError("installed holdout found an unexpected synthetic duplicate")
    last_fold = HoldoutRecorder.trained[-1]
    original_holdout = [row.to_dict() for row in holdout_records]

    class MutatingHoldout(HoldoutRecorder):
        @classmethod
        def train(cls, records, task):
            instance = super().train(records, task)
            for row in records:
                row.id = "modified"
                row.meta["rewrite_of"] = "modified"
            records.clear()
            return instance

        def score(self, record):
            record.id = "modified"
            record.source = "human"
            record.meta["rewrite_of"] = "modified"
            return .5

    if cross_generator_provenance(holdout_records, detector_cls=MutatingHoldout) != observed_folds:
        raise ValueError("installed holdout callbacks changed fold accounting")
    if [row.to_dict() for row in holdout_records] != original_holdout:
        raise ValueError("installed holdout callbacks changed caller records")
    train_human = next(row for row in last_fold.train_records if row.source == "human")
    test_ai = next(row for row in last_fold.test_records if row.source == "ai")
    test_ai = next(row for row in holdout_records if row.id == test_ai.id)
    test_ai.text = " \t" + train_human.text.upper() + "\n"
    HoldoutRecorder.trained = []
    try:
        cross_generator_provenance(holdout_records, detector_cls=HoldoutRecorder)
    except ValueError as exc:
        if "normalized text overlap" not in str(exc):
            raise
    else:
        raise ValueError("installed holdout accepted cross-partition repeated text")
    if HoldoutRecorder.trained:
        raise ValueError("installed holdout started training before complete admission")

    conformance = run_conformance_suite()
    if (conformance["suite"]["suite_version"] != "1.1.0"
            or conformance["summary"] != {"total": 33, "passed": 33, "failed": 0,
                                         "accept_cases": 7, "reject_cases": 26,
                                         "verdict": "pass"}):
        raise ValueError("installed LureEval conformance vectors did not reproduce")

    with tempfile.TemporaryDirectory(prefix="lure-audit-install-") as directory:
        root_path = Path(directory)
        source = root_path / "source.jsonl"
        output = root_path / "audit.json"
        save_jsonl([Lure(id="synthetic-audit", text="synthetic shared text", label=1,
                        source="human", typology="phishing")], source)
        arguments = ["audit-splits", "--split", f"train={source}", "--split", f"test={source}",
                     "--out", str(output)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(audit, "MAX_AUDIT_COMPARISONS", 0):
                if main(arguments) != 1 or output.exists():
                    raise ValueError("installed audit published an exhausted result")
            if main(arguments) != 0 or json.loads(output.read_bytes())["passed"] is not False:
                raise ValueError("installed audit lost complete leakage findings")
            original = output.read_bytes()
            if main(arguments) != 1 or output.read_bytes() != original:
                raise ValueError("installed audit overwrote existing evidence")

    identity = 'sha256:' + 'a' * 64
    reference = 'installed-probe:dev'
    for runtime_name in ('docker', 'podman'):
        inspected = identity if runtime_name == 'docker' else identity.removeprefix('sha256:')
        for adapter_class in (ContainerDetector, BoundaryContainerMonitor):
            state = {'exists': False}
            identifier = 'b' * 64

            def control(command, *, inspected=inspected, state=state,
                        identifier=identifier, **kwargs):
                if command[1:3] == ['image', 'inspect']:
                    output = inspected
                elif command[1] == 'create':
                    state.update(exists=True, command=command)
                    state['name'] = command[command.index('--name') + 1]
                    state['owner'] = command[command.index('--label') + 1].split('=', 1)[1]
                    output = identifier
                elif command[1:3] == ['container', 'inspect']:
                    output = json.dumps({'id': identifier, 'name': state['name'],
                                         'image': inspected, 'owner': state['owner']})
                elif command[1:3] == ['container', 'ls']:
                    output = identifier if state['exists'] else ''
                elif command[1:3] == ['container', 'rm']:
                    if command[-1] != identifier:
                        raise ValueError('installed OCI cleanup selected an unexpected container')
                    state['exists'] = False
                    output = identifier
                else:
                    raise ValueError('installed OCI control used an unexpected operation')
                return SimpleNamespace(stdout=output + '\n')

            with (patch('shutil.which', return_value='/synthetic/runtime'),
                  patch('subprocess.run', side_effect=control),
                  patch('subprocess.Popen', return_value=SimpleNamespace()) as launch):
                adapter = adapter_class(reference, runtime=runtime_name, allow_mutable_image=True)
                adapter._start()
                command = state['command']
                if adapter.image_id != identity or command[-1] != inspected:
                    raise ValueError('installed OCI adapter lost its admitted image binding')
                if not command[command.index('--label') + 1].startswith(OWNER_LABEL + '='):
                    raise ValueError('installed OCI container lacks an ownership marker')
                if command[command.index('--pull') + 1] != 'never':
                    raise ValueError('installed OCI adapter enabled implicit image pulls')
                if launch.call_args.args[0] != [runtime_name, 'start', '--attach',
                                                '--interactive', identifier]:
                    raise ValueError('installed OCI adapter attached to an unexpected container')
                adapter.close()
                if state['exists']:
                    raise ValueError('installed OCI adapter left its owned container behind')

    if loads_strict_json(b'{"a":[0]}', max_nodes=4) != {"a": [0]}:
        raise ValueError("installed JSON decoder changed bounded values")
    for payload in (b'[0,1,2,3]', b'0.' + b'0' * 5000):
        try:
            loads_strict_json(payload, max_nodes=4)
        except ValueError:
            pass
        else:
            raise ValueError("installed JSON decoder lost complexity admission")

    class HttpConnection:
        def __init__(self, wire):
            self.input = io.BytesIO(wire)
            self.output = bytearray()

        def makefile(self, *args, **kwargs):
            return self.input

        def sendall(self, payload):
            self.output.extend(payload)

        def settimeout(self, value):
            pass

    for headers, payload, expected in (
        (b'Content-Length: 2\r\n', b'{}', 200),
        (b'Content-Length: 2\r\nContent-Length: 2\r\n', b'{}', 400),
        (b'Content-Length: 9\r\n', b'{}', 400),
        (b'Content-Length: 45\r\n', b'{"PRIVATE_INSTALLED":1,"PRIVATE_INSTALLED":2}', 400),
    ):
        connection = HttpConnection(b'POST /v1/decide HTTP/1.1\r\n' + headers
                                    + b'Content-Type: application/json\r\n\r\n' + payload)
        server = SimpleNamespace(application=SimpleNamespace(decide=loads_strict_json))
        _Handler(connection, ('127.0.0.1', 1), server)
        response = bytes(connection.output)
        if (int(response.split(b' ', 2)[1]) != expected or b'PRIVATE_INSTALLED' in response
                or b'Connection: close' not in response):
            raise ValueError("installed runtime HTTP framing/redaction failed")

    malformed = HttpConnection(b'GET / HTTP/PRIVATE_INSTALLED\r\n\r\n')
    _Handler(malformed, ('127.0.0.1', 1), SimpleNamespace())
    head, separator, body = bytes(malformed.output).partition(b'\r\n\r\n')
    if (not separator or int(head.split(b' ', 2)[1]) != 400
            or b'Content-Type: application/json' not in head
            or b'Connection: close' not in head
            or b'PRIVATE_INSTALLED' in head + body
            or json.loads(body) != {"error": "invalid_http_request"}):
        raise ValueError("installed runtime malformed-version response lost HTTP framing")

    for wire, expected in (
        (b'GET /health HTTP/1.1\r\nX-PRIVATE_INSTALLED: ' + b'x' * 20000 + b'\r\n\r\n', 431),
        (b'GET /health HTTP/1.1\r\n', 400),
        (b'GET /health\r\n\r\n', 400),
    ):
        connection = HttpConnection(wire)
        _Handler(connection, ('127.0.0.1', 1), SimpleNamespace())
        output = bytes(connection.output)
        if int(output.split(b' ', 2)[1]) != expected or b'PRIVATE_INSTALLED' in output:
            raise ValueError('installed runtime head preflight failed')

    clock = [0.]

    class LateHead(io.BytesIO):
        def read1(self, size=-1):
            clock[0] = 6.
            return super().read1(size)

    connection = HttpConnection(b'')
    connection.input = LateHead(b'GET /health HTTP/1.1\r\n\r\n')
    with patch('lurebench.runtime_service.time.monotonic', side_effect=lambda: clock[0]):
        _Handler(connection, ('127.0.0.1', 1), SimpleNamespace())
    if int(connection.output.split(b' ', 2)[1]) != 408:
        raise ValueError('installed runtime head deadline admitted late input')

    with _TCPHTTPServer(('127.0.0.1', 0), _Handler, bind_and_activate=False,
                        max_connections=1) as server:
        closed = []
        server.shutdown_request = closed.append
        server._connection_slots.acquire()
        try:
            server.process_request('synthetic-at-capacity', None)
            if closed != ['synthetic-at-capacity']:
                raise ValueError("installed runtime lost pre-worker capacity rejection")
        finally:
            server._connection_slots.release()

    with tempfile.TemporaryDirectory(prefix='lru-') as directory:
        target = Path(directory) / 's'
        with _UnixHTTPServer(str(target), _Handler):
            if not target.is_socket() or target.stat().st_mode & 0o777 != 0o600:
                raise ValueError('installed Unix socket lost private permission setup')
        if target.exists():
            raise ValueError('installed Unix socket did not clean its owned entry')
        with _UnixHTTPServer(str(target), _Handler):
            target.rename(Path(directory) / 'original')
            target.write_bytes(b'synthetic replacement')
        if target.read_bytes() != b'synthetic replacement':
            raise ValueError('installed Unix cleanup removed a replacement')
        Path(directory).chmod(0o755)
        try:
            try:
                _UnixHTTPServer(str(Path(directory) / 'other'), _Handler)
            except ValueError:
                pass
            else:
                raise ValueError('installed Unix socket admitted a non-private parent')
        finally:
            Path(directory).chmod(0o700)

    with tempfile.TemporaryDirectory(prefix="lure-runtime-audit-install-") as directory:
        profile = default_runtime_profile()
        log = Path(directory) / 'receipts.jsonl'
        application = RuntimeDecisionApplication(RuntimePDP(profile), log, decision_wait_seconds=0)

        def runtime_request(sequence):
            return json.dumps(build_runtime_request(build_permit_request(sequence=sequence),
                profile=profile, correlation_id=f'installed-{sequence}',
                nonce=f'installed-nonce-{sequence}')).encode()

        with application._lock:
            try:
                application.decide(runtime_request(1))
            except RuntimeDecisionBusy:
                pass
            else:
                raise ValueError("installed runtime entered a busy decision engine")
            if log.read_bytes() or application.pdp._receipt_sequence != 0:
                raise ValueError("installed runtime changed state after busy admission")
        application.decide(runtime_request(1))
        with patch('lurebench.runtime_service.os.fsync', side_effect=OSError('synthetic sync fault')):
            try:
                application.decide(runtime_request(2))
            except RuntimeDecisionUnavailable:
                pass
            else:
                raise ValueError("installed runtime returned a decision after sync failure")
        preserved = log.read_bytes()
        try:
            application.decide(runtime_request(3))
        except RuntimeDecisionUnavailable:
            pass
        else:
            raise ValueError("installed runtime resumed after uncertain audit persistence")
        if log.read_bytes() != preserved or application.readiness()['ready']:
            raise ValueError("installed runtime modified failed evidence or lost its failure latch")
        connection = HttpConnection(b'GET /health HTTP/1.1\r\n\r\n')
        _Handler(connection, ('127.0.0.1', 1), SimpleNamespace(application=application))
        if int(connection.output.split(b' ', 2)[1]) != 503:
            raise ValueError("installed runtime health ignored its failure latch")

    limited = RuntimeDecisionApplication(RuntimePDP(), max_decisions=1)
    payload = json.dumps(build_runtime_request(build_permit_request(sequence=1),
        profile=limited.pdp.profile, correlation_id='installed-limit', nonce='installed-limit')).encode()
    if limited.decide(payload)['receipt']['chain']['sequence'] != 1:
        raise ValueError("installed runtime did not return the final permitted receipt")
    try:
        limited.decide(payload)
    except RuntimeDecisionExhausted:
        pass
    else:
        raise ValueError("installed runtime ignored its session ceiling")
    if (limited.pdp.receipt_count != 1
            or limited.readiness()['reason'] != 'decision_limit_reached'
            or limited.readiness()['decision_budget']['remaining'] != 0):
        raise ValueError("installed runtime changed exhausted state or lost its budget")

    if binomial_cdf(40000, 100000, .5) != 0.:
        raise ValueError("installed binomial recurrence retained a subnormal plateau")
    if not math.isclose(clopper_pearson_upper(1, 2, 1e-20), 1e-10, rel_tol=2e-13):
        raise ValueError("installed confidence inversion lost its small probability tail")
    if not math.isclose(clopper_pearson_upper(1, 2, math.ulp(0.0)),
                        math.sqrt(math.ulp(0.0)), rel_tol=2e-11):
        raise ValueError("installed confidence inversion lost its subnormal tail")
    expected_bound = -math.expm1(math.log1p(-.95) / 10000000)
    if not expected_bound <= clopper_pearson_upper(0, 10000000, .95) <= math.nextafter(
        expected_bound, math.inf,
    ):
        raise ValueError("installed zero-event bound lost its stable closed form")

    first, _ = build_policy("installed", "fraud", ["a", "b"], [0, 1], [.1, .9])
    changed, _ = build_policy("installed", "fraud", ["a", "b"], [0, 1], [.11, .9])
    if first.threshold != changed.threshold or first.policy_id == changed.policy_id:
        raise ValueError("installed policy identity lost its validation observations")
    binding = DetectorBinding("lurescope-portable-tfidf-exact-v1", "a" * 64, "b" * 64, "c" * 64)
    bound, _ = build_policy("tfidf-logreg", "fraud", ["a", "b"], [0, 1], [.1, .9],
                            detector_binding=binding)
    if bound.schema_version != 3 or bound.detector_binding != binding:
        raise ValueError("installed calibration lost exact configuration binding")
    try:
        validate_calibration_configuration("max_mcc", None, .95, 1001, 0)
    except ValueError:
        pass
    else:
        raise ValueError("installed calibration preflight accepted invalid diagnostic controls")

    validate_calibration_records([SimpleNamespace(meta={"review": "approved"})])
    for meta in ({"evaluation_role": "development_regression", "review": "approved"},
                 {"review": "pending"}, {"review": False}):
        try:
            validate_calibration_records([SimpleNamespace(meta=meta)])
        except ValueError:
            pass
        else:
            raise ValueError("installed calibration admitted explicitly ineligible metadata")

    probe = Lure("synthetic", "Synthetic input", 1, "ai", "phishing")
    try:
        LlamaGuardDetector()
    except ValueError as exc:
        if "allow_unsafe_upstream" not in str(exc):
            raise
    else:
        raise ValueError("installed Llama Guard implicitly loaded model frameworks")
    token_ids = SimpleNamespace(shape=(1, 2))
    token_ids.to = lambda device: token_ids
    reviewed = SimpleNamespace(
        tokenizer=SimpleNamespace(apply_chat_template=lambda *a, **kw: token_ids,
                                  decode=lambda *a, **kw: "safe", chat_template="synthetic"),
        model=SimpleNamespace(device="cpu", eval=lambda: None,
                              generate=lambda *a, **kw: [[1, 2, 3]]),
        inference_context=contextlib.nullcontext,
    )
    if LlamaGuardDetector(backend=reviewed, cache_context="d" * 64).score(probe) != 0.:
        raise ValueError("installed reviewed safety backend changed its verdict")
    moderation_scores = {name: .25 for name in CATEGORIES}
    moderation_result = {"results": [{"flagged": False, "category_scores": moderation_scores}]}
    moderation_client = SimpleNamespace(moderations=SimpleNamespace(
        create=lambda **kwargs: moderation_result,
    ))
    moderation = OpenAIModerationDetector(client=moderation_client, cache_context="c" * 64)
    if moderation.score(probe) != .25:
        raise ValueError("installed moderation adapter changed valid proxy scores")
    moderation_scores["violence"] = float("nan")
    try:
        moderation.score(probe)
    except RuntimeError:
        pass
    else:
        raise ValueError("installed moderation adapter masked invalid category scores")
    pipeline = SimpleNamespace(classes_=[1, 0], predict_proba=lambda texts: [[.75, .25]])
    trained = TfidfLogisticDetector.from_pipeline(pipeline, "provenance")
    if trained.task != "provenance" or trained.score(probe) != .75:
        raise ValueError("installed trained adapter lost task or class polarity")
    pipeline.predict_proba = lambda texts: [[.75, float("nan")]]
    try:
        trained.score(probe)
    except ValueError:
        pass
    else:
        raise ValueError("installed trained adapter accepted an invalid probability row")
    try:
        TfidfLogisticDetector.from_pipeline(
            SimpleNamespace(classes_=[0], predict_proba=lambda texts: [[1.]]), "fraud",
        )
    except ValueError:
        pass
    else:
        raise ValueError("installed trained adapter relabelled a one-class estimator")

    try:
        BinocularsDetector()
    except ValueError as exc:
        if "allow_unsafe_upstream" not in str(exc):
            raise
    else:
        raise ValueError("installed Binoculars adapter implicitly loaded upstream")
    backend = SimpleNamespace(max_token_observed=512,
        tokenizer=lambda *a, **kw: {"input_ids": [1, 2, 3]},
        compute_score=lambda text: float("nan"))
    binoculars = BinocularsDetector(backend=backend, cache_context="a" * 64)
    try:
        binoculars.score(Lure("synthetic", "Synthetic input", 1, "ai", "phishing"))
    except ValueError:
        pass
    else:
        raise ValueError("installed Binoculars adapter clipped invalid raw output")

    for operation in (run, collect_scores):
        record = Lure("snapshot", "Synthetic input", 1, "human", "phishing",
                      meta={"nested": ["unchanged"]})
        before = record.to_dict()

        def mutate(value):
            value.label = 0
            value.id = "modified"
            value.meta["nested"].clear()
            return 0.

        result = operation(SimpleNamespace(task="fraud", score=mutate), [record])
        if record.to_dict() != before:
            raise ValueError("installed harness let a callback modify caller records")
        if operation is run:
            if result.metrics.fn != 1 or result.metrics.tn != 0:
                raise ValueError("installed harness scored against callback-modified truth")
        elif result != (["snapshot"], [1], [0.]):
            raise ValueError("installed score collection lost captured IDs or targets")

    with tempfile.TemporaryDirectory(prefix="lure-panel-install-") as directory:
        work = Path(directory)
        moderation_cache = CachedDetector(moderation, str(work / "moderation.json"))
        try:
            moderation_cache.score(probe)
        except RuntimeError:
            pass
        else:
            raise ValueError("installed moderation cache accepted invalid provider evidence")
        if moderation_cache._cache:
            raise ValueError("installed moderation cache retained a malformed response")
        try:
            CachedDetector(trained, str(work / "unbound.json"))
        except ValueError:
            pass
        else:
            raise ValueError("installed trained adapter persisted unidentified pipeline scores")
        pipeline.predict_proba = lambda texts: [[.75, .25]]
        bound = TfidfLogisticDetector.from_pipeline(pipeline, "provenance", cache_context="a" * 64)
        bound_cache = CachedDetector(bound, str(work / "trained.json"))
        if bound_cache.score(probe) != .75:
            raise ValueError("installed bound pipeline changed class polarity")
        bound_cache.flush()
        changed = TfidfLogisticDetector.from_pipeline(pipeline, "provenance", cache_context="b" * 64)
        try:
            CachedDetector(changed, str(work / "trained.json"))
        except CacheReadError:
            pass
        else:
            raise ValueError("installed trained cache accepted another pipeline identity")
        records = [Lure(str(i), f"Synthetic installed fixture {i}", 1, "human", "phishing",
                        meta={"family_id": f"family-{i // 2}"}) for i in range(8)]
        save_jsonl(records, work / "records.jsonl")
        descriptors = []
        for name, value in (("baseline", .1), ("candidate", .9)):
            cache = CachedDetector(SimpleNamespace(name=name, task="fraud",
                score=lambda record, result=value: result), str(work / f"{name}.json"), flush_every=0)
            for record in records:
                cache.score(record)
            cache.flush()
            descriptors.append({"id": name, "name": name, "cache": f"{name}.json", "threshold": .5})
        (work / "plan.json").write_text(json.dumps({"schema_version": 1, "task": "fraud",
            "pairing_unit": "lineage", "baseline": descriptors[0], "candidates": descriptors[1:]}))
        arguments = ["--dataset", str(work / "records.jsonl"), "--plan", str(work / "plan.json")]

        def command(args, status):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                actual = main(args)
            if actual != status:
                raise ValueError("installed panel command returned unexpected status")
            return json.loads(output.getvalue())

        _check_command_guide(command)
        scenario = work.resolve() / "review-capacity.json"
        scenario.write_text(json.dumps({
            "schema": "lure-review-capacity-v1", "within": 1,
            "periods": [{"arrived": a, "base": b, "standby": s}
                        for a, b, s in [(2, 0, 2), (2, 2, 0), (0, 0, 0)]],
        }))
        slots = command(["plan-review", str(scenario)], 0)
        if (slots["minimum_added"] != 2 or slots["schedule"][0]["added"] != 2
                or slots["scenario_sha256"] != hashlib.sha256(scenario.read_bytes()).hexdigest()):
            raise ValueError("installed planner did not reserve early standby slots")
        limits = command(["stress-review", str(scenario), "--expected-sha256",
                          slots["scenario_sha256"]], 0)
        if (limits["committed"]["max_outage"] != [0, 0, 1]
                or limits["surge"] != limits["committed"]):
            raise ValueError("installed outage limits counted standby twice")
        limits = command(["review-headroom", str(scenario), "--expected-sha256",
                          slots["scenario_sha256"]], 0)
        if (limits["committed"]["guaranteed_extra"] != 0
                or limits["surge"]["binding_deadline"] != [2, 2]):
            raise ValueError("installed headroom ignored a later deadline")
        reserve = command(["reserve-review", str(scenario), "--extra", "1"], 1)
        if reserve["feasible"] or reserve["bottleneck"]["shortfall"] != 1:
            raise ValueError("installed advance reservation lost the shortage")
        counts = work.resolve() / "review-counts.json"
        counts.write_text(json.dumps({
            "schema": "lure-review-counts-v1", "within": 1, "target_bps": 7500,
            "periods": [{"arrived": a, "closed": c} for a, c in [(2, 0), (2, 1), (0, 2)]],
        }))
        delay = command(["review-delay", str(counts), "--expected-sha256",
                         hashlib.sha256(counts.read_bytes()).hexdigest()], 0)
        if (delay["on_time"] != {"low": 1, "high": 3}
                or delay["target_status"] != "indeterminate"):
            raise ValueError("installed timeliness audit assumed a queue order")
        boundary = work.resolve() / "boundary.json"
        pair = {
            "schema": "lure-review-rollover-counts-v1",
            "left": {"schema": "lure-review-counts-v1", "within": 1, "target_bps": 10000,
                     "periods": [{"arrived": 2, "closed": 1}]},
            "right": {"schema": "lure-review-window-counts-v1", "within": 1, "target_bps": 10000,
                      "opening_due": [1], "opening_overdue": 0,
                      "periods": [{"arrived": 0, "closed": 1}]},
        }
        boundary.write_text(json.dumps(pair))
        joint = command(["review-rollover", str(boundary)], 0)
        if joint["closed_ahead"] != 1 or joint["on_time"] != {"low": 2, "high": 2}:
            raise ValueError("installed rollover lost an early closure")
        size = command(["audit-size", "--population", "1000", "--max-total", "10"], 0)
        if size["minimum_clean_sample"] != 238:
            raise ValueError("installed clean audit planner returned the wrong size")
        for unresolved, upper in ((0, 10), (1, 17)):
            limit = command(["audit-bound", "--population", "1000", "--sample", "238",
                             "--confirmed", "0", "--unresolved", str(unresolved)], 0)
            if limit["upper_fraction"] != {"numerator": upper, "denominator": 1000}:
                raise ValueError("installed finite audit lost unresolved cases")

        # With both unrouted cases clear, recall is 0/0 or 1/1, never zero.
        routing = command(["routing-bounds", "--unrouted", "2", "2", "0", "0",
                           "--routed", "0", "1", "1"], 0)
        one = {"numerator": 1, "denominator": 1}
        if (routing["schema"] != "lurebench-routing-bounds-v1" or routing["processed"] != 4
                or routing["counts"]["tp"] != {"low": 0, "high": 1}
                or routing["rates"]["recall"] != {"low": one, "high": one, "undefined_possible": True}):
            raise ValueError("installed routing bounds lost conditional recall")

        resolved = command(["routing-bounds", "--unrouted", "4", "4", "1", "1",
                            "--routed", "2", "1", "0"], 0)
        two_thirds = {"numerator": 2, "denominator": 3}
        if (resolved["counts"]["fn"] != {"low": 1, "high": 2}
                or resolved["rates"]["false_positive_rate"] != {
                    "low": {"numerator": 1, "denominator": 4},
                    "high": {"numerator": 1, "denominator": 3}, "undefined_possible": False,
                } or resolved["rates"]["precision"] != {
                    "low": two_thirds, "high": two_thirds, "undefined_possible": False,
                }):
            raise ValueError("installed routing bounds miscounted resolved referrals")

        # Swapping ten referrals each way keeps workload flat but changes who is referred.
        shift = command(["referral-shift", "--both", "25", "--neither", "955",
                         "--added", "10", "10", "7", "1", "--removed", "10", "10", "2", "1",
                         "--confidence-bps", "9500"], 0)
        if shift != {
            "schema": "lurebench-referral-shift-v1",
            "confidence_bps": 9500, "tail_confidence_bps": 9875, "coverage_floor_bps": 9500,
            "both": 25, "neither": 955, "processed": 1000, "changed": 20,
            "added": {"population": 10, "sample": 10, "confirmed": 7, "unresolved": 1,
                      "fraud": {"low": 7, "high": 8}},
            "removed": {"population": 10, "sample": 10, "confirmed": 2, "unresolved": 1,
                        "fraud": {"low": 2, "high": 3}},
            "delta": {
                "referrals": 0,
                "fraud_referred": {"low": 4, "high": 6},
                "legitimate_referred": {"low": -6, "high": -4},
                "missed_fraud": {"low": -6, "high": -4},
            },
        }:
            raise ValueError("installed referral shift lost the effect at unchanged workload")
        _check_shift_plan(command)
        _check_payment_exposure(command, work)
        _check_payment_followup(command, work)
        # Later checks compare the flat work directory byte-for-byte.
        with tempfile.TemporaryDirectory(dir=work) as private:
            _check_pilot_replication(main, Path(private).resolve())
            _check_pilot_comparison(main, Path(private).resolve())

        budget = command(["audit-family-budget", "--sites", "3", "--confidence-bps", "8501"], 0)
        if budget != {"sites": 3, "confidence_bps": 8501, "site_confidence_bps": 9501,
                      "coverage_floor_bps": 8503, "unused_alpha_bps": 2}:
            raise ValueError("installed audit family rounded the error budget incorrectly")
        family = command(["audit-family", "--site", "6", "3", "0", "0",
                          "--site", "10", "5", "0", "1", "--site", "4", "4", "2", "0",
                          "--confidence-bps", "8501"], 0)
        # At 499 bps, 1/20 retains 3; 26/252 retains 5 but 6/252 rejects 6.
        limits = [(b["confidence_bps"], b["upper_total"]) for b in family["bounds"]]
        if (family["schema"] != "lurebench-audit-family-v1" or family["budget"] != budget
                or limits != [(9501, 3), (9501, 5), (9501, 2)]
                or family["totals"] != {
                    "population": 20, "sample": 12, "confirmed": 2, "unresolved": 1,
                    "cleared": 9, "possible": 3, "upper_total": 10,
                    "upper_fraction": {"numerator": 10, "denominator": 20},
                }):
            raise ValueError("installed audit family lost site limits or combined counts")

        allocation_args = ["audit-allocate", "--site", "2", "2", "0", "--site", "6", "3", "0",
                           "--site", "2", "2", "1", "--confidence-bps", "8501"]
        # Even the smallest nonzero tail (1/20) exceeds 499 bps, so sum U = 11 - sum s.
        # Six reviews suffice for 5; (1, 3, 2) wins the tie. At capacity, sum U = 4.
        allocation = {"schema": "lurebench-audit-allocation-v1", "budget": budget,
                      "capacity_upper_total": 4}
        if command([*allocation_args, "--max-total", "5"], 0) != {
            **allocation, "max_total": 5, "feasible": True,
            "minimum_reviews": 6, "projected_upper_total": 5,
            "sites": [
                {"population": 2, "capacity": 2, "reserve": 0, "sample": 1, "upper_total": 1},
                {"population": 6, "capacity": 3, "reserve": 0, "sample": 3, "upper_total": 3},
                {"population": 2, "capacity": 2, "reserve": 1, "sample": 2, "upper_total": 1},
            ],
        }:
            raise ValueError("installed audit allocation lost the minimum or site-order tie break")
        if command([*allocation_args, "--max-total", "3"], 1) != {
            **allocation, "max_total": 3, "feasible": False,
            "minimum_reviews": None, "projected_upper_total": None, "sites": [],
        }:
            raise ValueError("installed audit allocation misreported an infeasible target")

        evaluated = command(["eval", "--dataset", str(work / "records.jsonl"),
                             "--bootstrap", "20", "--seed", "41", "--json"], 0)[0]
        if (evaluated["metrics"]["n"] != 8 or evaluated["confidence_intervals"]["auc"] is not None
                or evaluated["confidence_interval_status"]["auc"]["status"] != "undefined_estimate"
                or evaluated["bootstrap"]["seed"] != 41):
            raise ValueError("installed evaluation lost single-class results")
        original_constructor = cli.get_detector
        original_leaderboard_constructor = leaderboard.get_detector
        attempted_constructors = []

        def forbidden(*args, **kwargs):
            attempted_constructors.append(True)
            raise AssertionError("invalid evaluation plan constructed a detector")

        cli.get_detector = leaderboard.get_detector = forbidden
        try:
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                invalid = main(["eval", "--dataset", str(work / "records.jsonl"), "--bootstrap", "-1"])
            if invalid != 2 or output.getvalue():
                raise ValueError("installed evaluation did not reject invalid bootstrap controls")
            try:
                leaderboard.evaluate_detectors(records, ["heuristic-v0", ["malformed"]])
            except ValueError:
                pass
            else:
                raise ValueError("installed leaderboard accepted a malformed plan")
            if attempted_constructors:
                raise ValueError("installed preflight ran a detector constructor")
        finally:
            cli.get_detector = original_constructor
            leaderboard.get_detector = original_leaderboard_constructor

        report = command(["compare-panel", *arguments], 0)
        if report["family_adjustment"]["adjusted_p_values"] != {"candidate": .125}:
            raise ValueError("installed panel arithmetic differs from synthetic reference")
        report_path = work / "report.json"
        report_path.write_text(json.dumps(report))
        before = {p.name: p.read_bytes() for p in work.iterdir()}
        verified = command(["verify-panel", *arguments, "--report", str(report_path)], 0)
        if not verified["matches_replay"] or before != {p.name: p.read_bytes() for p in work.iterdir()}:
            raise ValueError("installed verification failed or mutated inputs")
        report["family_adjustment"]["adjusted_p_values"]["candidate"] = 0.
        report_path.write_text(json.dumps(report))
        if command(["verify-panel", *arguments, "--report", str(report_path)], 1)["matches_replay"]:
            raise ValueError("installed verification accepted altered report")
        uncertainty_args = ["--dataset", str(work / "records.jsonl"), "--cache",
                            str(work / "baseline.json"), "--detector-name", "baseline",
                            "--task", "fraud", "--replicates", "30"]
        uncertainty = command(["uncertainty-cached", *uncertainty_args], 0)
        if (uncertainty["sample"]["resampling_units"] != 4
                or uncertainty["metrics"]["auc"]["status"] != "undefined_estimate"
                or uncertainty["metrics"]["recall"]["estimate"] != 0.):
            raise ValueError("installed uncertainty did not preserve grouping or undefined metrics")
        uncertainty_path = work / "uncertainty.json"
        uncertainty_path.write_text(json.dumps(uncertainty))
        verification_args = ["verify-uncertainty", *uncertainty_args,
                             "--report", str(uncertainty_path)]
        before = {p.name: p.read_bytes() for p in work.iterdir()}
        if not command(verification_args, 0)["matches_replay"]:
            raise ValueError("installed uncertainty did not reproduce")
        if before != {p.name: p.read_bytes() for p in work.iterdir()}:
            raise ValueError("installed uncertainty verification mutated inputs")
        uncertainty["metrics"]["recall"]["estimate"] = 1.
        uncertainty_path.write_text(json.dumps(uncertainty))
        if command(verification_args, 1)["matches_replay"]:
            raise ValueError("installed uncertainty accepted altered report")
        schema = root / "lurebench/spec/detector-uncertainty-v1.schema.json"
        if not schema.is_file() or json.loads(schema.read_text())["properties"]["schema_version"] != {"const": 1}:
            raise ValueError("installed uncertainty schema is missing")
    from lurebench.detectors.cache import ReplayDetector
    from lurebench.predictions import (
        import_predictions,
        verify_predictions,
        write_prediction_template,
    )

    with tempfile.TemporaryDirectory(prefix="lure-prediction-install-") as directory:
        work = Path(directory) / "sources"
        work.mkdir(mode=0o700)
        dataset, predictions = work / "messages.jsonl", work / "predictions.json"
        records = [Lure("one", "Synthetic positive", 1, "human", "phishing"),
                   Lure("two", "Synthetic negative", 0, "human", "benign")]
        save_jsonl(records, dataset)
        write_prediction_template(dataset, predictions, task="fraud", name="installed", context="test-v1")
        value = json.loads(predictions.read_bytes())
        value["records"][0].update(status="scored", score=0.)
        value["records"][1].update(status="abstained", score=None)
        predictions.write_text(json.dumps(value))
        bundle = work / "import"
        receipt = import_predictions(dataset, predictions, bundle)
        if not verify_predictions(dataset, predictions, bundle)["matches_replay"]:
            raise ValueError("installed external predictions did not reproduce")
        replay = ReplayDetector(str(bundle / "scores.json"), name="installed", task="fraud",
                                cache_namespace=receipt["detector"]["namespace"])
        if [replay.score(r) for r in records] != [0., None]:
            raise ValueError("installed prediction import changed zero or abstention")
        (bundle / "scores.json").write_bytes(b"{}")
        if verify_predictions(dataset, predictions, bundle)["matches_replay"]:
            raise ValueError("installed prediction verification missed altered cache bytes")
        schema = root / "lurebench/spec/external-predictions-v1.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": "lurebench-predictions-v1"}:
            raise ValueError("installed external prediction schema missing")
        from lurebench.inspect_bridge import INSPECT_VERSION, PROFILE

        declaration = {
            "schema": PROFILE, "task": "fraud", "scorer": "probability",
            "score_semantics": "positive_class_probability",
            "dataset_sha256": value["dataset_sha256"],
        }
        log = {
            "version": 2, "status": "success", "total_samples": 2,
            "eval": {
                "eval_id": "installed-eval", "run_id": "installed-run",
                "model": "synthetic/no-model", "dataset": {"samples": 2},
                "config": {"epochs": 1, "retry_on_error": 0},
                "packages": {"inspect_ai": INSPECT_VERSION},
                "metadata": {"lurebench": declaration},
            },
            "metadata": {"lurebench": declaration},
            "results": {
                "total_samples": 2, "completed_samples": 2,
                "scores": [{"name": "probability", "scored_samples": 2,
                            "unscored_samples": 0}],
            },
            "samples": [{"id": r.id, "epoch": 1, "input": r.text,
                         "scores": {"probability": {"value": p}}}
                        for r, p in zip(records, (0.8, 0.2), strict=True)],
        }
        log_path, converted = work / "inspect.json", work / "converted.json"
        log_path.write_text(json.dumps(log))
        arguments = ["--dataset", str(dataset), "--log", str(log_path)]
        command(["convert-inspect-predictions", *arguments, "--out", str(converted)], 0)
        if not command(["verify-inspect-predictions", *arguments,
                        "--predictions", str(converted)], 0)["matches_replay"]:
            raise ValueError("installed Inspect conversion did not reproduce")
        converted_bundle = work / "converted-import"
        import_predictions(dataset, converted, converted_bundle)
        if not verify_predictions(dataset, converted, converted_bundle)["matches_replay"]:
            raise ValueError("installed Inspect output cannot enter prediction replay")
        original = converted.read_bytes()
        log["samples"][0]["scores"]["probability"]["value"] = "C"
        log_path.write_text(json.dumps(log))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if main(["convert-inspect-predictions", *arguments, "--out", str(converted)]) != 2:
                raise ValueError("installed Inspect conversion accepted a correctness score")
        if converted.read_bytes() != original:
            raise ValueError("installed Inspect conversion overwrote retained evidence")
        schema = root / "lurebench/spec/inspect-probability-profile-v1.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": PROFILE}:
            raise ValueError("installed Inspect probability declaration schema missing")
        study = work / "trials"
        command(["prepare-trials", "--dataset", str(dataset), "--task", "fraud",
                 "--detector-name", "synthetic", "--context", "installed-study",
                 "--threshold", "0.5", "--trials", "3", "--out", str(study)], 0)
        from lurebench.inspect_trials import PROFILE as TRIAL_PROFILE

        declaration.update(schema=TRIAL_PROFILE,
                           plan_sha256=hashlib.sha256((study / "plan.json").read_bytes()).hexdigest())
        log["eval"]["model"] = "synthetic"
        log["eval"]["config"]["epochs"] = 3
        log["total_samples"] = 6
        log["results"].update(total_samples=6, completed_samples=5)
        log["samples"] = [
            {"id": r.id, "epoch": epoch, "input": r.text,
             "scores": {"probability": {"value": 0.8 if epoch == 1 else 0.2}}}
            for r in records for epoch in (1, 2, 3)
        ]
        log["samples"][-1].update(scores={}, error={
            "message": "synthetic error", "traceback": "", "traceback_ansi": "",
        })
        log_path.write_text(json.dumps(log))
        trial_bundle = work / "inspect-trials"
        inspect_arguments = ["--dataset", str(dataset), "--plan", str(study / "plan.json"),
                             "--log", str(log_path)]
        converted_trials = command(["convert-inspect-trials", *inspect_arguments,
                                    "--out", str(trial_bundle)], 1)
        if converted_trials["counts"] != {"scored": 5, "error": 1, "abstained": 0, "pending": 0}:
            raise ValueError("installed Inspect trial conversion lost individual outcomes")
        if not command(["verify-inspect-trials", *inspect_arguments,
                        "--bundle", str(trial_bundle)], 0)["matches_replay"]:
            raise ValueError("installed Inspect trial conversion did not reproduce")
        imported_trials = command([
            "evaluate-trials", "--dataset", str(dataset), "--plan", str(study / "plan.json"),
            "--outcomes", str(trial_bundle / "outcomes.json"),
            "--out", str(work / "inspect-trial-report.json"),
        ], 1)
        if imported_trials["case_reliability"]["decision_flip"]["lower_count"] != 2:
            raise ValueError("installed Inspect trial conversion averaged away flips")
        retained = (trial_bundle / "outcomes.json").read_bytes()
        (trial_bundle / "outcomes.json").write_bytes(retained + b" ")
        if command(["verify-inspect-trials", *inspect_arguments,
                    "--bundle", str(trial_bundle)], 1)["matches_replay"]:
            raise ValueError("installed Inspect trial replay ignored changed bytes")
        schema = root / "lurebench/spec/inspect-trials-profile-v1.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": TRIAL_PROFILE}:
            raise ValueError("installed Inspect trial declaration schema missing")
        outcomes = json.loads((study / "outcomes.json").read_bytes())
        for row in outcomes["outcomes"]:
            if row["id"] == "two":
                row.update(status="abstained")
            elif row["trial"] == 3:
                row.update(status="error", error_code="timeout")
            else:
                row.update(status="scored", score=0.9 if row["trial"] == 1 else 0.1)
        observed = work / "trial-outcomes.json"
        observed.write_text(json.dumps(outcomes))
        report_path = work / "trial-report.json"
        arguments = ["--dataset", str(dataset), "--plan", str(study / "plan.json"),
                     "--outcomes", str(observed)]
        report = command(["evaluate-trials", *arguments, "--out", str(report_path)], 1)
        if (report["state"] != "completed_with_errors"
                or report["attempts"]["outcomes"] != {
                    "scored": 2, "abstained": 3, "error": 1, "pending": 0,
                } or report["case_reliability"]["decision_flip"]["lower_count"] != 1):
            raise ValueError("installed repeated-trial accounting lost failures or flips")
        if not command(["verify-trials", *arguments,
                        "--report", str(report_path)], 0)["matches_replay"]:
            raise ValueError("installed repeated-trial report did not reproduce")
        report["study"]["records"] = True
        report_path.write_text(json.dumps(report))
        if command(["verify-trials", *arguments,
                    "--report", str(report_path)], 1)["matches_replay"]:
            raise ValueError("installed trial replay equated a boolean with a count")
        outcomes["outcomes"].pop()
        observed.write_text(json.dumps(outcomes))
        absent = work / "absent-report.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if main(["evaluate-trials", *arguments, "--out", str(absent)]) != 2 or absent.exists():
                raise ValueError("installed trial accounting silently dropped a scheduled slot")
        for name in ("plan", "outcomes", "report"):
            schema = root / f"lurebench/spec/trial-{name}-v1.schema.json"
            if json.loads(schema.read_bytes())["properties"]["schema"] != {
                "const": f"lurebench-trial-{name}-v1",
            }:
                raise ValueError("installed trial schema missing")
        trial_sources = []
        for name, probability in (("baseline", .9), ("candidate", .1)):
            measured = json.loads((study / "outcomes.json").read_bytes())
            for row in measured["outcomes"]:
                row.update(status="scored", score=probability)
            trial_path = work / f"{name}-trial-grid.json"
            trial_path.write_text(json.dumps(measured))
            trial_sources.extend([f"--{name}-plan", str(study / "plan.json"),
                                  f"--{name}-outcomes", str(trial_path)])
        compare_args = ["--dataset", str(dataset), *trial_sources]
        evidence_path = work / "label-evidence.json"
        prepared = command(["prepare-label-evidence", "--dataset", str(dataset),
                            "--reviewer", "synthetic-reviewer-a", "--reviewer", "synthetic-reviewer-b",
                            "--rubric", "synthetic-installed-check", "--out", str(evidence_path)], 0)
        if prepared["status"] != "unreviewed" or prepared["records"] != 2:
            raise ValueError("installed label preparation inferred reference judgments")
        _check_private_assignments(command, work, dataset, evidence_path, root)
        label_args = [*compare_args, "--evidence", str(evidence_path)]
        label_path = work / "label-sensitivity.json"
        sensitivity = command(["compare-label-sensitivity", *label_args, "--out", str(label_path)], 0)
        if (sensitivity["review_coverage"]["unreviewed"] != 2
                or sensitivity["analysis"]["original"]["correct"] != 0
                or sensitivity["analysis"]["observed"]["correct"] != {
                    "lower": -6, "upper": 6, "direction": "unresolved",
                }):
            raise ValueError("installed reference sensitivity lost disputed alternatives")
        if not command(["verify-label-sensitivity", *label_args,
                        "--report", str(label_path)], 0)["matches_replay"]:
            raise ValueError("installed reference sensitivity did not reproduce")
        rate_path = work / "label-rates.json"
        rates = command(["compare-label-rates", *label_args, "--out", str(rate_path)], 0)
        false_alarm = rates["analysis"]["metrics"]["false_positive_response"]
        if (rates["reference_report"] != sensitivity
                or false_alarm["class_presence"] != "sometimes_absent"
                or false_alarm["observed"] != {
                    "lower": {"numerator": -3, "denominator": 3},
                    "upper": {"numerator": -3, "denominator": 3},
                    "direction": "decreased",
                }):
            raise ValueError("installed conditional rates lost undefined classes or exact denominators")
        if not command(["verify-label-rates", *label_args,
                        "--report", str(rate_path)], 0)["matches_replay"]:
            raise ValueError("installed conditional rate report did not reproduce")
        rate_bytes = rate_path.read_bytes()
        rate_path.write_bytes(rate_bytes + b" ")
        if command(["verify-label-rates", *label_args,
                    "--report", str(rate_path)], 1)["matches_replay"]:
            raise ValueError("installed conditional rate replay ignored changed bytes")
        rate_path.write_bytes(rate_bytes)
        rate_schema = root / "lurebench/spec/label-rates-v1.schema.json"
        if json.loads(rate_schema.read_bytes())["properties"]["schema"] != {
            "const": "lurebench-label-rates-v1",
        }:
            raise ValueError("installed conditional rate schema missing")
        label_bytes = label_path.read_bytes()
        label_path.write_bytes(label_bytes + b" ")
        if command(["verify-label-sensitivity", *label_args,
                    "--report", str(label_path)], 1)["matches_replay"]:
            raise ValueError("installed reference replay ignored changed bytes")
        label_path.write_bytes(label_bytes)
        for kind in ("evidence", "sensitivity", "review-bundle"):
            label_schema = root / f"lurebench/spec/label-{kind}-v1.schema.json"
            if json.loads(label_schema.read_bytes())["properties"]["schema"] != {
                "const": f"lurebench-label-{kind}-v1",
            }:
                raise ValueError(f"installed label {kind} schema missing")

        reviews = []
        for kind, path in (("sensitivity", label_path), ("rates", rate_path)):
            target = work / f"private-label-{kind}"
            receipt = command(["export-label-review", *label_args, "--kind", kind,
                               "--report", str(path), "--out", str(target),
                               "--include-private-source"], 0)
            if (receipt["schema"] != "lurebench-label-review-export-v1"
                    or receipt["kind"] != kind or receipt["matches_replay"] is not True
                    or receipt["files"] != 8 or len(list(target.iterdir())) != 8):
                raise ValueError(f"installed {kind} review did not export eight files")
            relocated = target.rename(Path(directory) / f"relocated-{kind}")
            reviews.append((relocated, kind, receipt))
        # Make all original paths unavailable during replay, then resume the trial checks.
        retained = work.rename(Path(directory) / "retained")
        for relocated, kind, receipt in reviews:
            _check_relocated_label_review(command, relocated, kind, receipt)
        retained.rename(work)

        comparison_path = work / "trial-comparison.json"
        compared = command(["compare-trials", *compare_args, "--out", str(comparison_path)], 0)
        if (compared["case_changes"]["new_any_wrong_response"] != 1 or
                compared["case_changes"]["removed_any_wrong_response"] != 1):
            raise ValueError("installed trial comparison cancelled new failures against recoveries")
        if not command(["verify-trial-comparison", *compare_args,
                        "--report", str(comparison_path)], 0)["matches_replay"]:
            raise ValueError("installed trial comparison did not reproduce")
        comparison_path.write_bytes(comparison_path.read_bytes() + b" ")
        if command(["verify-trial-comparison", *compare_args,
                    "--report", str(comparison_path)], 1)["matches_replay"]:
            raise ValueError("installed trial comparison missed altered report bytes")
        schema = root / "lurebench/spec/trial-comparison-v1.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": "lurebench-trial-comparison-v1"}:
            raise ValueError("installed trial comparison schema missing")
        frequency_path = work / "trial-count-changes.json"
        frequency = command(["compare-trials", *compare_args, "--count-changes", "--out", str(frequency_path)], 0)
        if (frequency["schema"] != "lurebench-trial-comparison-v2" or
                frequency["count_change_summary"]["wrong"] != {
                    "increased": 1, "decreased": 1, "unchanged": 0, "unresolved": 0}):
            raise ValueError("installed frequency comparison lost opposite case directions")
        if not command(["verify-trial-comparison", *compare_args,
                        "--report", str(frequency_path)], 0)["matches_replay"]:
            raise ValueError("installed frequency comparison did not reproduce")
        frequency["cases"][0]["count_changes"]["wrong"]["lower"] = -100
        frequency_path.write_text(json.dumps(frequency))
        if command(["verify-trial-comparison", *compare_args,
                    "--report", str(frequency_path)], 1)["matches_replay"]:
            raise ValueError("installed frequency replay accepted a forged bound")
        schema = root / "lurebench/spec/trial-comparison-v2.schema.json"
        if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": "lurebench-trial-comparison-v2"}:
            raise ValueError("installed frequency schema missing")
        trial_handoff = work / "trial-handoff"
        handoff_args = ["--dataset", str(dataset), "--plan", str(study / "plan.json")]
        command(["prepare-trial-handoff", *handoff_args, "--out", str(trial_handoff)], 0)
        handoff_args += ["--handoff", str(trial_handoff)]
        if not command(["verify-trial-handoff", *handoff_args], 0)["matches_replay"]:
            raise ValueError("installed trial handoff did not reproduce")
        share_request = json.loads((trial_handoff / "share/request.json").read_bytes())
        if (set(share_request) != {"schema", "task", "positive_class", "score_semantics", "detector", "trials", "records"}
                or any(set(row) != {"id", "text"} for row in share_request["records"])):
            raise ValueError("installed trial handoff exposed unexpected share fields")
        response = json.loads((trial_handoff / "share/response-template.json").read_bytes())
        for index, row in enumerate(response["outcomes"]):
            status = ("scored", "pending", "error", "abstained", "scored", "scored")[index]
            row.update(status=status, score=.5 if status == "scored" else None,
                       error_code="timeout" if status == "error" else None)
        response["outcomes"].reverse()
        response_path = work / "trial-handoff-response.json"
        response_path.write_text(json.dumps(response))
        handoff_args += ["--response", str(response_path)]
        converted_handoff = work / "trial-handoff-converted"
        conversion = command(["convert-trial-handoff", *handoff_args, "--out", str(converted_handoff)], 1)
        if conversion["counts"] != {"scored": 3, "pending": 1, "error": 1, "abstained": 1}:
            raise ValueError("installed trial handoff lost a nonresponse")
        if not command(["verify-trial-handoff-outcomes", *handoff_args,
                        "--bundle", str(converted_handoff)], 0)["matches_replay"]:
            raise ValueError("installed handoff outcomes did not reproduce")
        command(["evaluate-trials", "--dataset", str(dataset), "--plan", str(study / "plan.json"),
                 "--outcomes", str(converted_handoff / "outcomes.json"),
                 "--out", str(work / "handoff-trial-report.json")], 1)
        receipt_path = converted_handoff / "conversion.json"
        receipt_path.write_bytes(receipt_path.read_bytes() + b" ")
        if command(["verify-trial-handoff-outcomes", *handoff_args,
                    "--bundle", str(converted_handoff)], 1)["matches_replay"]:
            raise ValueError("installed trial handoff accepted changed receipt bytes")
        for kind in ("request", "response", "private-plan"):
            schema = root / f"lurebench/spec/trial-handoff-{kind}-v1.schema.json"
            if json.loads(schema.read_bytes())["properties"]["schema"] != {
                "const": f"lurebench-trial-handoff-{kind}-v1",
            }:
                raise ValueError("installed trial handoff schema missing")
        slice_plan = work / "trial-slices.json"
        slice_report = work / "trial-slice-report.json"
        slice_args = ["--dataset", str(dataset), "--plan", str(study / "plan.json")]
        command(["prepare-trial-slices", *slice_args, "--field", "meta.reviewed_channel",
                 "--value", "email", "--value", "sms", "--out", str(slice_plan)], 0)
        slice_args += ["--slices", str(slice_plan), "--outcomes", str(converted_handoff / "outcomes.json")]
        partition = command(["evaluate-trial-slices", *slice_args, "--out", str(slice_report)], 1)
        if (partition["coverage"]["missing"] != 2 or partition["coverage"]["empty_declared_values"] != 2
                or partition["overall"]["attempts"]["outcomes"] != conversion["counts"]):
            raise ValueError("installed partition lost missing metadata or handoff outcomes")
        if not command(["verify-trial-slices", *slice_args, "--report", str(slice_report)], 0)["matches_replay"]:
            raise ValueError("installed operational partition did not reproduce")
        slice_report.write_bytes(slice_report.read_bytes() + b" ")
        if command(["verify-trial-slices", *slice_args, "--report", str(slice_report)], 1)["matches_replay"]:
            raise ValueError("installed partition ignored altered report bytes")
        for kind in ("plan", "report"):
            schema = root / f"lurebench/spec/trial-slice-{kind}-v1.schema.json"
            if json.loads(schema.read_bytes())["properties"]["schema"] != {"const": f"lurebench-trial-slice-{kind}-v1"}:
                raise ValueError("installed operational partition schema missing")
        group_comparison = work / "trial-slice-comparison.json"
        group_args = [*compare_args, "--baseline-slices", str(slice_plan), "--candidate-slices", str(slice_plan)]
        grouped = command(["compare-trial-slices", *group_args, "--out", str(group_comparison)], 1)
        if (grouped["overall"]["case_changes"] != compared["case_changes"]
                or grouped["coverage"]["missing"] != 2 or grouped["coverage"]["empty_declared_values"] != 2):
            raise ValueError("installed group comparison lost case changes or missing coverage")
        if not command(["verify-trial-slice-comparison", *group_args,
                        "--report", str(group_comparison)], 0)["matches_replay"]:
            raise ValueError("installed group comparison did not reproduce")
        review_bundle = work / "private-trial-review"
        review_receipt = command(["export-trial-review", *group_args,
                                  "--report", str(group_comparison), "--out", str(review_bundle),
                                  "--include-private-source"], 0)
        if not review_receipt["matches_replay"] or review_receipt["files"] != 9:
            raise ValueError("installed private trial review did not export exactly")
        if not command(["verify-trial-review", "--bundle", str(review_bundle)], 0)["matches_replay"]:
            raise ValueError("installed private trial review did not reproduce")
        manifest = review_bundle / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        if command(["verify-trial-review", "--bundle", str(review_bundle)], 1)["matches_replay"]:
            raise ValueError("installed private trial review ignored altered manifest")
        review_schema = root / "lurebench/spec/trial-review-bundle-v1.schema.json"
        if json.loads(review_schema.read_bytes())["properties"]["schema"] != {
            "const": "lurebench-trial-review-bundle-v1",
        }:
            raise ValueError("installed private trial review schema missing")
        group_comparison.write_bytes(group_comparison.read_bytes() + b" ")
        if command(["verify-trial-slice-comparison", *group_args,
                    "--report", str(group_comparison)], 1)["matches_replay"]:
            raise ValueError("installed group comparison ignored changed bytes")
        group_schema = root / "lurebench/spec/trial-slice-comparison-v1.schema.json"
        if json.loads(group_schema.read_bytes())["properties"]["schema"] != {"const": "lurebench-trial-slice-comparison-v1"}:
            raise ValueError("installed group comparison schema missing")
        handoff = work / "handoff"
        command(["prepare-handoff", "--dataset", str(dataset), "--task", "fraud",
                 "--detector-name", "synthetic", "--context", "installed-handoff",
                 "--out", str(handoff)], 0)
        handoff_args = ["--dataset", str(dataset), "--bundle", str(handoff)]
        if not command(["verify-handoff", *handoff_args], 0)["matches_replay"]:
            raise ValueError("installed label-withheld handoff did not reproduce")
        returned = json.loads((handoff / "share/response-template.json").read_bytes())
        for row in returned["records"]:
            row.update(status="abstained", score=None)
        response, mapped = work / "response.json", work / "mapped.json"
        response.write_text(json.dumps(returned))
        handoff_args.extend(["--response", str(response)])
        command(["convert-handoff", *handoff_args, "--out", str(mapped)], 0)
        if not command(["verify-handoff-predictions", *handoff_args,
                        "--predictions", str(mapped)], 0)["matches_replay"]:
            raise ValueError("installed handoff conversion did not reproduce")
        if {row["id"] for row in json.loads(mapped.read_bytes())["records"]} != {"one", "two"}:
            raise ValueError("installed handoff lost private record identity")
        for name in ("request", "response", "private-plan"):
            schema = root / f"lurebench/spec/label-withheld-{name}-v1.schema.json"
            if json.loads(schema.read_bytes())["properties"]["schema"] != {
                "const": f"lurebench-label-withheld-{name}-v1",
            }:
                raise ValueError("installed handoff schema missing")
    from lurebench.corpus import gate
    from lurebench.regression_comparison import (
        verify_regression_comparison,
        write_regression_comparison,
    )
    from lurebench.regressions import (
        prepare_regressions,
        verify_regressions,
        write_regression_report,
    )

    with tempfile.TemporaryDirectory(prefix="lure-regression-install-") as directory:
        work = Path(directory)
        dataset, plan, predictions, report = (
            work / name for name in ("cases.jsonl", "plan.json", "predictions.json", "report.json")
        )
        sample = Lure("regression", "Synthetic installed regression", 1, "ai", "phishing",
                      generator="synthetic-fixture",
                      meta={"evaluation_role": "development_regression", "synthetic": True,
                            "license": "Apache-2.0", "family_id": "synthetic-family",
                            "label_review": "synthetic_fixture"})
        save_jsonl([sample], dataset)
        prepare_regressions(dataset, plan, name="installed", context="synthetic", threshold=.5)
        write_prediction_template(dataset, predictions, task="fraud",
                                  name="installed", context="synthetic")
        value = json.loads(predictions.read_bytes())
        value["records"][0].update(status="abstained", score=None)
        predictions.write_text(json.dumps(value))
        observed = write_regression_report(dataset, plan, predictions, report)
        if observed["expectations_met"] or observed["counts"]["abstained"] != 1:
            raise ValueError("installed regression hid abstention")
        if not verify_regressions(dataset, plan, predictions, report)["matches_replay"]:
            raise ValueError("installed regression did not reproduce")
        try:
            gate([sample])
        except ValueError:
            pass
        else:
            raise ValueError("installed corpus gate admitted a development regression")
        comparison_report = work / "comparison.json"
        inputs = (dataset, plan, predictions, plan, predictions)
        changes = write_regression_comparison(*inputs, comparison_report)
        if (not changes["no_new_failures"] or changes["candidate_expectations_met"]
                or changes["counts"]["unresolved"] != 1):
            raise ValueError("installed regression comparison hid existing abstention")
        if not verify_regression_comparison(*inputs, comparison_report)["matches_replay"]:
            raise ValueError("installed regression comparison did not reproduce")
        comparison_report.write_bytes(b"{}")
        if verify_regression_comparison(*inputs, comparison_report)["matches_replay"]:
            raise ValueError("installed regression comparison accepted altered report")
        for filename in ("regression-plan-v1", "regression-report-v1", "regression-comparison-v1"):
            if not (root / "lurebench/spec" / (filename + ".schema.json")).is_file():
                raise ValueError("installed regression schema missing")

    for name, module in tuple(sys.modules.items()):
        if name == "lurebench" or name.startswith("lurebench."):
            location = getattr(module, "__file__", None)
            if not location or not Path(location).resolve().is_relative_to(root):
                raise ValueError("producer import escaped installed root")
    print("Verified installed evaluation preflight, interval availability, harness isolation, "
          "external/Inspect predictions, handoffs, trials, regressions, panel and uncertainty replay "
          "without optional imports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-root", type=Path, required=True)
    check(parser.parse_args().installed_root)
