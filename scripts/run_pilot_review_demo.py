"""Rehearse a private pilot transfer and detect a withheld failure offline.

Run from the LureBench checkout: python3 -B -E -S -m scripts.run_pilot_review_demo
All records and approvals are simulated. No pilot, model or provider is run.
"""

import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from lurebench.cli import _encode_pilot_json, _write_pilot_summary
from lurebench.cli import main as bench


def _save(path, doc):
    raw = _encode_pilot_json(doc)
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return sha256(raw).hexdigest()


def _run(args, *, reject=False):
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        status = bench(args)
    if reject:
        if status != 2 or out.getvalue() or not err.getvalue():
            raise ValueError("negative control failed")
    elif status != 0 or err.getvalue():
        raise ValueError("rehearsal command failed")
    return out.getvalue()


def _transfer(desk):
    with TemporaryDirectory() as source:
        root = Path(source).resolve()
        plan = root / "plan.json"
        pin = _save(plan, {"schema": "lure-pilot-replication-plan-v1",
                           "study_id": "ab" * 16, "slots": 3, "target_seconds": 60})
        # The intake desk logs pins on arrival, before the coordinator selects
        # the report inputs. The third slot never returned.
        register, groups = [], []
        for slot, outcome in enumerate(("setup_failed", "verified"), 1):
            path = root / f"attempt-{slot}.json"
            digest = _save(path, {
                "schema": "lure-pilot-attempt-v1", "plan_sha256": pin, "slot": slot,
                "outcome": outcome, "elapsed_seconds": 60 if slot == 2 else None,
                "manifest_sha256": "c" * 64 if slot == 2 else None,
            })
            register.append({"slot": slot, "attempt_sha256": digest})
            groups.append(["--attempt", str(path), digest])
        intake = desk / "register.json"
        receipt = _save(intake, {"schema": "lure-pilot-intake-v1", "plan_sha256": pin,
                                 "attempts": register, "supplements": []})
        reviews = []
        for name, returns in (("complete", groups), ("omitted", groups[1:])):
            path = root / "review.json"
            report = _run(["pilot-replication", str(plan), "--expected-sha256", pin,
                           *(arg for group in returns for arg in group), "--review-out", str(path)])
            approved = sha256(path.read_bytes()).hexdigest()
            moved = desk / f"{name}.json"
            path.rename(moved)
            reviews.append((["pilot-review", str(moved), "--expected-sha256", approved], report))
    return reviews, ["--intake", str(intake), receipt]


def rehearse():
    with TemporaryDirectory() as destination:
        reviews, register = _transfer(Path(destination).resolve())
        # The original files no longer exist. Both internally consistent
        # reviews replay, but only one agrees with the independent receipt.
        for command, report in reviews:
            if _run(command) != report:
                raise ValueError("relocated report mismatch")
        complete, omitted = reviews
        result = json.loads(_run([*complete[0], *register]))
        if (result["matched"] is not True or result["report"] != json.loads(complete[1])
                or result["report"]["possible_verified"] != {"low": 1, "high": 2}
                or json.loads(omitted[1])["possible_verified"] != {"low": 1, "high": 3}):
            raise ValueError("unexpected bounds")
        _run([*omitted[0], *register], reject=True)
    return {"synthetic": True, "slots": 3, "returns_at_intake": 2,
            "relocated_replays": 2, "matched_register": 1, "omitted_failure": "rejected"}


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args in (["--help"], ["-h"]):
        return _write_pilot_summary((__doc__ + "\n").encode())
    if not args:
        try:
            return _write_pilot_summary(_encode_pilot_json(rehearse()))
        except (Exception, SystemExit):
            pass
    print("! Offline review rehearsal failed. Use --help for instructions.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
