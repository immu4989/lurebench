# Count every planned offline pilot attempt

**Sending evidence to a second authorized reviewer?** Export
[one private review file](PILOT_REVIEW.md) instead of sending a list of local
paths. The recipient can check the original report and any late evidence
without access to the coordinator's machine.

**Did at least four of eight assigned teams verify the synthetic pilot
within 60 seconds?** An evaluator who looks only at timed verifications
sees one on time out of two. The unreleased `pilot-replication` command
keeps all eight planned slots in the denominator, including teams that
never got past setup or never reported.

Comparing two revisions? [Match assignments across both rosters](PILOT_COMPARISON.md)
before collecting attempts. Two separate summaries cannot tell which
evaluators gained or lost the ability to verify a run.

## Try it locally with LureBench alone

From the root of this LureBench source checkout, paste the block into a
POSIX shell. Use an existing Python 3.11+ interpreter (replace
`.venv/bin/python` with `python3` if needed). It uses only the standard
library and this checkout, with site packages disabled. No LureScope,
network, credentials or install needed.

The example saves the summary, creates a private coordinator follow-up
file, then replays both in reverse submission order. It also tries to
withhold the setup failure. Only the summary and check status are printed;
the temporary directory is removed on exit. All data are invented; no
pilot runs here. Computing pins beside the files is for this exercise only.

```sh
.venv/bin/python -B -E -S - <<'PY'
import json
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

def save(path, raw):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return sha256(raw).hexdigest()

def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()

with TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    plan = root / "plan.json"
    pin = save(plan, encode({
        "schema": "lure-pilot-replication-plan-v1", "study_id": "ab" * 16,
        "slots": 8, "target_seconds": 60,
    }))
    attempts = []
    for slot, outcome, seconds in [
        (1, "setup_failed", 5),
        (2, "verified", 60),
        (3, "run_failed", None),
        (4, "verification_failed", 30),
        (5, "stopped", 12),
        (6, "verified", 61),
        # Slot 7 never reported.
        (8, "verified", None),
    ]:
        path = root / f"attempt-{slot}.json"
        digest = save(path, encode({
            "schema": "lure-pilot-attempt-v1", "plan_sha256": pin,
            "slot": slot, "outcome": outcome, "elapsed_seconds": seconds,
            "manifest_sha256": f"{slot:064x}" if outcome == "verified" else None,
        }))
        attempts.append(["--attempt", path, digest])

    def run(groups, *extra):
        cmd = [sys.executable, "-B", "-E", "-S", "-m", "lurebench.cli",
               "pilot-replication", plan, "--expected-sha256", pin]
        for group in groups:
            cmd.extend(group)
        return subprocess.run([*cmd, *extra], capture_output=True)

    first = run(attempts)
    assert first.returncode == 0 and not first.stderr
    summary = root / "summary.json"
    save(summary, first.stdout)

    private = root / "followup.json"
    created = run(attempts, "--verify", summary, "--followup-out", private)
    assert created.returncode == 0 and created.stdout == first.stdout
    assert private.read_bytes() == encode({
        "schema": "lure-pilot-followup-v1", "plan_sha256": pin,
        "evidence_sha256": json.loads(first.stdout)["evidence_sha256"],
        "missing_slots": [7], "untimed_verified_slots": [8],
    })
    replay = run(reversed(attempts), "--verify", summary, "--verify-followup", private)
    assert replay.returncode == 0 and replay.stdout == first.stdout
    for flag, saved in [("--verify", summary), ("--verify-followup", private)]:
        omitted = run(attempts[1:], flag, saved)
        assert omitted.returncode == 2 and not omitted.stdout and omitted.stderr
    print(first.stdout.decode(), end="")
    print("Replay matched; omitting the setup failure was rejected.")
PY
```

## Read the result

The `lure-pilot-replication-v1` summary should give these counts:

| Field | Expected | Why |
| --- | --- | --- |
| `reported` / `slots` | 7 / 8 | One report per returned slot. |
| `missing` | 1 | No file for slot 7. |
| `outcomes` | 3 `verified`, 1 each of the other four outcomes | One failure each at setup, run and verification, plus one stop. |
| `verified_timing` | 1 within target, 1 over, 1 unknown | 60 seconds qualifies, 61 does not, and slot 8 has no time. |
| `possible_verified` | 3–4 of 8 | Only the missing slot could add a verification. |
| `possible_within_target` | 1–3 of 8 | Slot 8 and the missing slot could each add one timely verification. |

For any roster, `missing = slots - reported`. The three timing counts sum
to `outcomes.verified`, not to `reported`. A failure or stop never earns
timing credit, even if fast. The two ranges are inclusive counts:

- `possible_verified`: `low = verified`; `high = low + missing`.
- `possible_within_target`: `low = within_target`; `high = low + unknown + missing`.

These are bounds on the planned slots, not confidence intervals. The
answer here is **no**: even if both unknowns resolve in favor of the
teams, at most three could have finished on time. Report **1–3 of 8**,
not a 50% success rate.

## Collect and check a handoff

1. **Before attempts**, agree on consent, the software revision, when the
   clock starts and stops, the reporting cutoff and how to handle retries.
   Assign each planned attempt one numbered slot. Record these decisions
   and the private assignment list separately. Approve the exact plan bytes
   and retain their SHA-256 independently of the files you receive.
2. **At collection**, request one plan-bound attempt file and a separately
   approved SHA-256 for that file per return. Include failures and stops;
   do not substitute a successful retry. With a compatible LureScope
   checkout, `pilot-attempt` derives `verified` from a locally checked
   operational pilot bundle and pinned receipt. The team keeps the bundle.
   Give Bench the **attempt file's** digest, not the receipt or manifest pin.
3. **At cutoff**, omit `--attempt` for nonresponses; `missing` is not an
   outcome. With no returns, all slots are missing and both ranges run
   from zero to `slots`. An invalid file is an error, not a nonresponse.

Command shape (repeat the entire `--attempt` pair for each return):

```text
python3 -m lurebench.cli pilot-replication PLAN.json --expected-sha256 PLAN_HEX
    [--attempt ATTEMPT.json ATTEMPT_HEX] ... [--verify SUMMARY.json]
    [--followup-out NEW.json | --verify-followup PRIVATE.json]
```

### File contract

Use regular local files, **1–4096 bytes each**, including the saved
summary and follow-up. Avoid symlinks anywhere in the path. Each plan
or attempt is one strict UTF-8 JSON object with exactly the fields below,
no duplicates. Use plain JSON integers for counts and times, never
booleans, floats or strings. All SHA-256 values are 64 lowercase ASCII
hex characters over the exact bytes, including whitespace and line endings.

- **Plan**: `schema` = `lure-pilot-replication-plan-v1`, `study_id` =
  32 lowercase ASCII hex characters (use a fresh random ID), `slots` =
  1–200, `target_seconds` = 1–86400. This is the replication roster,
  not the pilot's internal gate plan.
- **Attempt**: `schema` = `lure-pilot-attempt-v1`, `plan_sha256` matching
  the approved plan, unique `slot` from 1 through `slots`, `outcome`,
  `elapsed_seconds` (1–604800 or explicit `null` if unknown) and
  `manifest_sha256`. For `verified`, supply the digest of the pilot's
  `manifest.jsonl`; no two verified slots may reuse it. For
  `setup_failed`, `run_failed`, `verification_failed` or `stopped`, the
  manifest field must be `null`. Do not omit either nullable field.

### Private coordinator follow-up

Choose at most one: `--followup-out NEW.json` creates a file without
overwriting; `--verify-followup PRIVATE.json` checks it byte for byte.
Either can accompany `--verify SUMMARY.json`. The summary on stdout stays
byte-identical and never lists slots.

Both options require a trusted, printable local POSIX path ending in
lowercase `.json` (no symlinks, `..` components, leading `//`, colons
or backslashes). The immediate parent must be `0700`; Bench creates or
checks a single-link `0600` file.
If publication fails after linking, the destination may remain. Stop and
inspect privately; never assume success from existence, unlink an unverified
file or retry over it. Use a fresh path after checking the directory and
replay against the independently retained inputs.

The file is compact sorted-key JSON plus LF, with exactly `schema` =
`lure-pilot-followup-v1`, the summary's `plan_sha256` and `evidence_sha256`,
and two exhaustive, disjoint arrays in ascending numeric order:

- `missing_slots`: `[7]`. Check whether the team submitted a return.
- `untimed_verified_slots`: `[8]`. Ask for the original elapsed time if
  available; otherwise keep it unknown. Slot 3 also lacks a time, but a
  failed run belongs on neither list. Do not ask for a retry.

With no returns, the first list contains every slot and the second is empty.
Share the file only with the authorized coordinator. Match slots privately
to the separate assignment list; never attach either list to the summary.
Follow-up runs locally without hooks or providers. It neither contacts
teams nor changes the cutoff record.

In Python, `lurebench.pilot_replication.replication_accounting(plan_raw,
expected_sha256, attempts)` returns `(summary, private_followup)` in one
validated pass. Use `replication_report` for the summary alone.

### Save and replay

On exit **0**, save stdout unchanged to a new private file. The CLI emits
one compact, sorted-key JSON object plus a final LF; it has no `--out`.
Rerun with the same plan, attempts and pins, adding `--verify SUMMARY.json`.
Bench compares bytes before printing the same summary. Never redirect
stdout over an input or saved file. Keep originals independently: replay
cannot detect substitution if all references and inputs are replaced.

The report binds the plan separately as `plan_sha256`. For
`evidence_sha256`, hash the concatenated ASCII lines
`slot:attempt_sha256\n` in **numeric** slot order (decimal slot, colon,
lowercase digest, LF), skipping missing slots. No reports means hashing
empty bytes. Reordering pairs is harmless; even reformatting a return
and approving a new pin changes the evidence despite identical counts.

Only `--attempt` and `--supplement` may repeat. Invalid or conflicting
options, changed inputs or mismatched saved bytes give exit **2**, a
diagnostic on stderr and no stdout. Check paths, modes, sizes, pins, plan
binding, duplicate slots or manifests and the saved bytes privately.

Withholding the five-second setup failure changes `missing_slots` to
`[1, 7]` and widens the timely range to **1–4 of 8**, turning “no” into
“unknown.” Replay against either original catches the omission. If a
report was withheld from the start, it looks like nonresponse. Reconcile
against a [separate collection log](PILOT_INTAKE.md).

## Reconcile late evidence without rewriting the cutoff

Keep the original plan, returns and pins. At cutoff, independently record
the SHA-256 of the **whole summary file** (compact sorted JSON plus LF),
not its `evidence_sha256`. Bench must reproduce those exact bytes from
the plan and original `--attempt` files before applying any supplements.

Try a separate five-slot rehearsal from a provisioned LureScope checkout
with a reviewed sibling LureBench supporting addenda:

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m scripts.run_replication_demo --addendum
```

Slot 2's recovered time is 121 seconds for the same verified manifest,
over the 120-second target. Missing slot 5 reports `run_failed`. The
cutoff allowed 2–3 verifications and 1–3 on time. The new evidence gives
**exactly 2 verified and 1 on time out of 5**.
Look for matched replay and rejection of a different manifest for slot 2.
The rehearsal uses invented times, authenticates no returns and keeps no files.

From LureBench, adapt the paths to your own files and set the shell
variables to their independently approved pins. Include `--attempt` for
**every** original return (none if all were missing):

```sh
python3 -B -E -S -m lurebench.cli pilot-replication plan.json --expected-sha256 "$plan_pin" \
  --attempt attempt-1.json "$a1" --attempt attempt-2.json "$a2" \
  --attempt attempt-3.json "$a3" --attempt attempt-4.json "$a4" \
  --cutoff summary.json "$cutoff_pin" \
  --supplement timed-2.json "$s2" --supplement late-5.json "$s5"
```

Each `--supplement` takes a full attempt file and its pin. Supply at least
one, at most once per slot. Only two changes to the **original** cutoff
are allowed:

- `late_returns` (here 1): a missing slot's first return, including a
  failure or stop. No retries or manifest reuse across slots.
- `times_supplied` (here 1): change only `elapsed_seconds` from `null` to
  a known duration for an existing `verified` slot. Keep its manifest pin.

Save stdout separately as `addendum.json`. The `lure-pilot-addendum-v1`
report includes both counters, `cutoff_sha256`, the original `cutoff` and
the recomputed `supplemented` summary. Add `--verify addendum.json` on replay
to check the entire saved result. Never chain updates or combine this
mode with `--followup-out` or `--verify-followup`.

**Check more than counts.** A supplement cannot replace a failure or stop.
Swapping slot 3's setup failure with slot 4's stop in the originals keeps
all totals but changes `evidence_sha256`. Even with fresh attempt pins,
replay against the retained cutoff fails. Keep a private log of slot and
file pins separate from the handoff, including supplements. Check it for
retries: a digest cannot establish that a late return was the first attempt.

In Python, call `lurebench.pilot_replication.addendum_report(plan_raw,
expected_sha256, attempts, cutoff_raw, cutoff_sha256, supplements)`.
Both lists contain `(file_bytes, sha256_hex)` pairs.

## Privacy and limits

Use private directories (`0700`) and files (`0600`) for all records. Bench
enforces these modes for the follow-up, private review and independent
intake files and their immediate parents, not all input documents.
Keep inputs stable: rereading them is not an atomic snapshot. Keep paths,
command history, pins, reports and logs private: small counts can identify
participants and digests can link runs. Do not include names, messages,
credentials or raw pilot data.

Exit 0 confirms the supplied records passed the checks, not that any team
met the target. Bench does not open pilot bundles or establish participant
identity, consent, independence, elapsed times or completeness. A replay
is not a new trial. This synthetic exercise establishes no field detection
performance, adoption, compliance, government endorsement or release
readiness.
