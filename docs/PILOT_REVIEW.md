# Replay a private pilot handoff from one file

Can a second evaluator reproduce the coordinator's counts offline after
the original files move? Give them **one private review file** and its
SHA-256 through a separate trusted channel. They need no source paths,
individual attempt pins, pilot bundles or LureScope installation.

**Unreleased.** Both people run these commands from a reviewed LureBench
source checkout with Python 3.11+ on POSIX. The published producer and
LureScope's locked dependency do not support this workflow yet.

## Try it now without preparing any files

From the LureBench checkout:

```sh
python3 -B -E -S -m scripts.run_pilot_review_demo
```

Expect **two relocated replays but only one match**. The synthetic intake
desk receives two of three assignments: a setup failure and a verification.
One coordinator report omits the failure. Both files are internally
consistent, so replay alone accepts both after the source directory is
gone. Only the complete report agrees with the [separately recorded intake
pins](PILOT_INTAKE.md). The rehearsal deletes its temporary data. It simulates
both roles in a single process; it does not establish independence.

### Run a five-minute comprehension check

Before showing the command's explanation, give a consenting reviewer a
fresh checkout and this question: **Two reports replay. How many should
we accept for review, and why?** Ask them to run the example and record
their decision before discussing the answer. Keep the exercise synthetic.

| What to record locally | Passing answer |
|---|---|
| Replays versus matches | Two files replay. Only one agrees with intake. |
| Meaning of the discrepancy | An omitted setup failure looks like a missing return. This is not evidence that the pilot improved. |
| What is still unknown? | The third slot never reported. Even the matching file cannot establish who ran the pilot. |
| Recommended action | Hold the inconsistent report and ask the intake desk to reconcile it. Do not retry the failed slot to improve the rate. |

Record elapsed time, incorrect decisions and abandoned attempts, not just
speed among successful reviewers. Use the same starting conditions for
each person. The five-minute target is a proposed test, not a measured
result. The [GOV.UK benchmarking guide](https://www.gov.uk/service-manual/measuring-success/usability-benchmarking-a-website-or-whole-service)
describes using tasks with a clear answer and measuring completion and time.

## Coordinator: choose one report

Use the [replication examples](PILOT_REPLICATION.md) as two separate
studies. Their demos remove temporary files. The commands below assume
you retained the named inputs and saved report in a private directory
outside the checkout (mode `0700`, no symlinks). Set `src` to its absolute
path and each pin variable to the independently approved SHA-256 of the
corresponding file. Start with an unused `review.json` name.

**Eight slots, ordinary summary.** Include all seven returns, even the
setup failure. Slot 7 has no file.

```sh
python3 -B -E -S -m lurebench.cli pilot-replication "$src/plan.json" --expected-sha256 "$plan_pin" \
  --attempt "$src/attempt-1.json" "$a1" --attempt "$src/attempt-2.json" "$a2" \
  --attempt "$src/attempt-3.json" "$a3" --attempt "$src/attempt-4.json" "$a4" \
  --attempt "$src/attempt-5.json" "$a5" --attempt "$src/attempt-6.json" "$a6" \
  --attempt "$src/attempt-8.json" "$a8" \
  --verify "$src/summary.json" --review-out "$src/review.json"
```

Expect 7 reported, 1 missing, 3 verified (1 within 60 seconds, 1 over,
1 untimed). That allows 3–4 verified and **1–3 on time out of 8**. Four
on time is impossible. Omitting slot 1 must fail against the saved summary.

**Five slots, [addendum](PILOT_REPLICATION.md#reconcile-late-evidence-without-rewriting-the-cutoff).**
Keep all four original returns. Pin the entire cutoff summary, including
its final LF. Supply `--cutoff` and at least one `--supplement` together.

```sh
python3 -B -E -S -m lurebench.cli pilot-replication "$src/plan.json" --expected-sha256 "$plan_pin" \
  --attempt "$src/attempt-1.json" "$a1" --attempt "$src/attempt-2.json" "$a2" \
  --attempt "$src/attempt-3.json" "$a3" --attempt "$src/attempt-4.json" "$a4" \
  --cutoff "$src/summary.json" "$cutoff_pin" \
  --supplement "$src/timed-2.json" "$s2" --supplement "$src/late-5.json" "$s5" \
  --verify "$src/addendum.json" --review-out "$src/review.json"
```

The cutoff stays at 2–3 verified and 1–3 on time. Slot 2's recovered
121 seconds exceeds 120; slot 5 reports `run_failed`. Expect
`times_supplied: 1`, `late_returns: 1` and **2 verified, 1 on time out of 5**
in `supplemented`.

In either command, `--verify` checks the saved report byte for byte; omit
that option and its argument if none exists. Never combine `--review-out`
with `--followup-out` or `--verify-followup`. Only the unchanged summary or
addendum goes to stdout. **After exit 0**, obtain the review pin separately:

```sh
shasum -a 256 "$src/review.json"
```

Send only the 64 lowercase hex digits through the trusted channel. For a local
rehearsal, set `inbox` to an unused absolute directory path outside `src`
and copy only the review under a new name:

```sh
mkdir -m 700 "$inbox" && cp "$src/review.json" "$inbox/received.json"
```

## Recipient: replay after relocation

Set `inbox` to the receiving directory and `review_pin` to the independently
received **whole review** digest. Never derive it from the received copy
or substitute the plan, cutoff or `evidence_sha256` digest.

```sh
python3 -B -E -S -m lurebench.cli pilot-review "$inbox/received.json" --expected-sha256 "$review_pin"
```

Replay is read-only. It checks the pin, rebuilds the digests and report
from the embedded originals and checks the exact canonical bytes. Exit 0
prints only the same report, including its final LF. A wrong pin or edited
file gives exit 2, a sanitized diagnostic on stderr and no report. Stop
and check privately; do not approve a new pin to clear a mismatch.

Replay cannot tell whether the coordinator **left out a return before
export**. If you have the intake desk's independently frozen register,
[run the receipt-by-receipt check](PILOT_INTAKE.md#recipient-check-both-files-offline)
before interpreting any missing slots as nonresponses.

## Limits and privacy

- Use a trusted `0700` parent and a regular, single-link `0600` file ending
  in `.json` on both sides. The [private path rules](PILOT_REPLICATION.md#private-coordinator-follow-up)
  apply. Keep files stable: two reads are not an atomic snapshot. Creation
  never overwrites. A late error can leave a file; existence is not success.
- The `lure-pilot-review-v1` file is compact, sorted JSON plus LF, at most
  4 MiB (4,194,304 bytes). It retains the exact plan, original attempts,
  cutoff and supplements if present, and report as strings, with each
  batch in numeric slot order. No paths or external references. The
  4,096-byte limit per original, report or separate follow-up still applies.
- Keep the review, pins and even aggregate counts private. Small groups
  can identify people. A digest binds bytes, not authorship, timing or
  completeness. Reconcile returns against a separate collection log:
  a failure withheld before approval can look like nonresponse. Replaying
  synthetic evidence is not a new trial or a measure of field performance.
