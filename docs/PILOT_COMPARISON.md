# Compare two offline pilot revisions

**Did more teams verify the offline synthetic pilot within 60 seconds
on the candidate revision?** An evaluator sees three confirmed timely
verifications on each revision. Matching reveals two definite gains
and one definite loss. Across all six planned pairs, the candidate could
finish **one behind to two ahead**. The evidence is inconclusive.

## Read the six pairs

This invented coordinator table shows the **private** assignment. A is
baseline, B is candidate. Times are seconds; 60 counts. Match by the
approved slot pair; neither equal slot numbers nor file order implies a match.

| A slot | A outcome | B slot | B outcome | Planned first |
| ---: | --- | ---: | --- | :---: |
| 1 | verified 60 | 2 | verification_failed | A |
| 2 | setup_failed | 1 | verified 55 | B |
| 3 | run_failed | 4 | verified 60 | A |
| 4 | verified 55 | 3 | missing | B |
| 5 | verified 45 | 6 | missing | A |
| 6 | verified, untimed | 5 | verified 40 | B |

| Metric (6 planned) | A | B | Gains | Losses | Change (B − A) | Both | Neither | Unresolved |
| --- | --- | --- | --- | --- | --- | ---: | ---: | ---: |
| `verified` | 4 | 3–5 | 2 | 1–3 | −1 to +1 | 1 | 0 | 2 |
| `within_target` | 3–4 | 3–5 | 2–3 | 1–3 | −1 to +2 | 0 | 0 | 3 |

For each metric a gain is no → yes, a loss yes → no. `both` and `neither`
count known yes/yes and no/no. If either answer is unknown, count the
pair once in `unresolved`. A missing return could be unsuccessful, verified
late or verified on time. An untimed verification is still verified but
could be late or on time. Failures and stops are no for both metrics.

The last pair can add a timely gain but cannot add a verification gain.
`change` is the candidate count minus the baseline count over all planned
slots: the timely extremes are 3 − 4 and 5 − 3. The `{low, high}` bounds on
`gains`, `losses` and `change` are sharp **separately**, not confidence
intervals. Don't combine extremes: a pair missing both returns could
produce a gain or a loss, never both.

Swapping the first two B matches would hide one known gain and one known
loss without changing either arm's totals. Freeze the pairing before seeing
outcomes.

## Prepare and replay a comparison

1. Agree on the matching unit, consent, setup, clock, retry rule and
   cutoff. Use two [v1 replication plans and their attempt format](PILOT_REPLICATION.md#file-contract).
   Require different `study_id` values but the same `slots` (1–200) and
   `target_seconds` (1–86400).
2. Approve a private pairing file and retain its exact-byte SHA-256
   independently **before** collection. Use strict UTF-8 JSON (1–32768
   bytes), no duplicate or extra keys. The only fields are:

   - `schema`: `lure-pilot-pairing-v1`.
   - `baseline_plan_sha256`, `candidate_plan_sha256`: pins of the exact plan files.
   - `baseline_revision_sha256`, `candidate_revision_sha256`: externally
     preapproved artifact identifiers. All four pins must be distinct.
   - `pairs`: an array of objects like
     `{"baseline_slot":1,"candidate_slot":2,"first":"baseline"}`.
     Each column must use every integer from 1 through `slots` exactly
     once, including nonrespondents. Any row order is valid; changing the
     file changes its pin. `first` is the planned `baseline` or `candidate`.
3. Collect one independently pinned attempt per return, bound to its own
   plan. Keep failures and stops. Omit the flag for missing returns;
   invalid evidence is an error, not missing. Never reuse a verified
   manifest digest within or across arms. Use regular local files without
   symlinks, 1–4096 bytes each for plans, attempts and saved report.

```text
lurebench pilot-comparison PAIRING.json --expected-sha256 PAIRING_PIN
    --baseline-plan FILE --candidate-plan FILE
    [--baseline-attempt FILE PIN] ... [--candidate-attempt FILE PIN] ...
    [--verify SUMMARY.json]
```

All pins are 64 lowercase hex characters over exact bytes, including any
final newline. Each attempt PIN hashes the **attempt file**, not its manifest.
On exit 0, save stdout unchanged to a fresh file: compact sorted-key JSON
plus LF. Keep the original for byte-for-byte replay.
Replay with the same inputs and `--verify SUMMARY.json`; attempt flags
can arrive in any order. A mismatch or invalid input gives exit 2, a
private diagnostic on stderr and no summary. Never redirect over evidence.

In Python, `lurebench.pilot_comparison.comparison_report(pairing_raw,
expected_sha256, baseline_plan_raw, candidate_plan_raw, baseline_attempts,
candidate_attempts)` takes file bytes, the pairing pin as text and two
lists of `(attempt_bytes, pin_text)` tuples. It returns a dict or raises
`ValueError` for malformed inputs.

## Try it with LureBench alone

Paste this into a POSIX shell at the root of the unreleased LureBench
checkout with Python 3.11+. It uses only the standard library and local
source. No install, LureScope, credentials or network needed. The files,
revision identifiers and manifest pins are invented; computing pins beside
the files is for this exercise only. The example runs no actual pilot
and removes its temporary files on exit.

```sh
python3 -B -E -S - <<'PY'
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

with TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()

    def save(name, obj):
        path = root / (name + ".json")
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        path.touch(mode=0o600, exist_ok=False)
        path.write_bytes(raw)
        return path, sha256(raw).hexdigest()

    plan = dict(schema="lure-pilot-replication-plan-v1", slots=6, target_seconds=60)
    a, pa = save("baseline", dict(plan, study_id="ab" * 16))
    b, pb = save("candidate", dict(plan, study_id="cd" * 16))
    pairing, pin = save("pairing", {
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": pa, "candidate_plan_sha256": pb,
        "baseline_revision_sha256": sha256(b"artifact A").hexdigest(),
        "candidate_revision_sha256": sha256(b"artifact B").hexdigest(),
        "pairs": [{"baseline_slot": i, "candidate_slot": j,
                   "first": "baseline" if i % 2 else "candidate"}
                  for i, j in [(1, 2), (2, 1), (3, 4), (4, 3), (5, 6), (6, 5)]],
    })

    attempts = []
    for arm, plan_pin, rows in [
        ("baseline", pa, [(1, "verified", 60), (2, "setup_failed", None),
                          (3, "run_failed", None), (4, "verified", 55),
                          (5, "verified", 45), (6, "verified", None)]),
        ("candidate", pb, [(1, "verified", 55), (2, "verification_failed", None),
                           (4, "verified", 60), (5, "verified", 40)]),
    ]:
        for slot, outcome, seconds in rows:
            name = f"{arm}-{slot}"
            path, digest = save(name, {
                "schema": "lure-pilot-attempt-v1", "plan_sha256": plan_pin,
                "slot": slot, "outcome": outcome, "elapsed_seconds": seconds,
                "manifest_sha256": sha256(name.encode()).hexdigest()
                                   if outcome == "verified" else None,
            })
            attempts.append([f"--{arm}-attempt", path, digest])

    def run(groups, *extra):
        cmd = [sys.executable, "-B", "-E", "-S", "-m", "lurebench.cli",
               "pilot-comparison", pairing, "--expected-sha256", pin,
               "--baseline-plan", a, "--candidate-plan", b]
        for group in groups:
            cmd.extend(group)
        return subprocess.run([*cmd, *extra], capture_output=True)

    first = run(attempts)
    assert first.returncode == 0 and not first.stderr
    summary, _ = save("summary", first.stdout)
    replay = run(reversed(attempts), "--verify", summary)
    assert replay.returncode == 0 and replay.stdout == first.stdout
    omitted = run(attempts[:1] + attempts[2:], "--verify", summary)
    assert omitted.returncode == 2 and omitted.stderr and not omitted.stdout
    print(first.stdout.decode(), end="")
    print("Replay matched; omitting the setup failure was rejected.")
PY
```

## What can the coordinator share?

**Review only the aggregate for sharing.** The `lure-pilot-comparison-v1`
report contains `schema`, `pairing_sha256`, `slots`, `target_seconds`,
`planned_first` (here `{"baseline":3,"candidate":3}`), full v1 replication
summaries under `baseline` and `candidate` (including plan and evidence
digests), and the two metrics above. It omits the slot map, individual
returns and revision pins. Small counts and linkable hashes can still
identify participants. Exit 0 means the inputs passed, not that B won.

**Keep the evidence private.** Retain the pairing, roster, plans, approvals,
attempts, independent pins, bundles and collection log in private storage.
Reconcile the log at cutoff: a return withheld from the start looks
missing. Replay checks bytes against retained evidence; it cannot detect
replacement of every reference or prove identity, artifact used, actual
order, elapsed time or independence.

## Why pair and counterbalance?

[GSA officials told GAO (p. 27)](https://www.gao.gov/assets/gao-26-107859.pdf#page=31)
that they needed testing to judge whether newer model versions justified
higher prices. This comparison covers reproducibility, not cost or
model quality. Applying [NIST's definition of pairing](https://www.itl.nist.gov/div898/handbook/prc/section3/prc311.htm),
match the same team and setup across revisions; a valid slot map alone
cannot establish a meaningful match.

Counterbalance which revision goes first where possible; balance is
advised, not required. Reset the environment and log deviations privately.
Practice or cached setup can favor the second run even with a balanced
plan (see [GOV.UK on order and carryover effects](https://www.gov.uk/guidance/crossover-randomised-controlled-trial-comparative-studies)).
Bench counts planned order; it neither randomizes nor adjusts for it.
This synthetic comparison establishes no causal effect, field performance,
adoption, endorsement or conformance.
