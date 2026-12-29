# Did every logged return reach the private review?

A recipient can [replay a review](PILOT_REVIEW.md) even if the coordinator
left out a setup failure before assembly. It looks like a nonresponse.
Use `--intake` to check the review against the intake desk's independent
record of what actually arrived, including failures and stops.

## Intake desk: record at receipt, before assembly

1. Retain the approved plan's SHA-256. As each first return arrives, log
   its assigned slot and the SHA-256 of the **whole attempt file**, including
   any final newline. Check it against the sender's separately supplied pin.
   Resolve conflicts privately; never substitute a retry or invent a row
   for a missing return.
2. Freeze the original `attempts` at cutoff. Log late first returns and
   recovered times separately in `supplements`. Keep this log independent
   of the coordinator and reviewer. Never reconstruct it from the review.
3. Before the coordinator assembles each review, export the corresponding
   log as private `intake.json`. Use strict UTF-8 JSON, at most 65,536 bytes,
   with exactly these fields. Replace each placeholder with 64 lowercase
   hex digits; repeat the row for each logged file.

```json
{
  "schema": "lure-pilot-intake-v1",
  "plan_sha256": "<plan file pin>",
  "attempts": [{"slot": 1, "attempt_sha256": "<original slot 1 file pin>"}],
  "supplements": []
}
```

Both arrays are required. Each holds 0–200 rows in any order, one per
integer slot in that batch (1 through the plan's slot count). Use the same
row format for supplements, with the **supplement file's** pin. Include no
names, paths, outcomes, manifest pins or report digests.

For the two separate [review examples](PILOT_REVIEW.md):

- **Ordinary (8 slots):** log slots 1–6 and 8, including slot 1's setup
  failure. Leave `supplements` empty. Expect 7 attempts, 0 supplements and
  1 missing (slot 7). A review omitting slot 1 must fail this check.
- **Addendum (5 slots):** keep originals 1–4. Log `timed-2.json` at slot 2
  and `late-5.json` at slot 5 in `supplements`. Expect 4 attempts and 2
  supplements. A slot can appear in both batches only to supply a missing
  time for an original verification with the same manifest. Slot 5's late
  failure stays out of the cutoff.

Before assembly, pin the finished register with `shasum -a 256 intake.json`.
Send the register privately to the recipient and its digest directly over
a separate trusted channel. The coordinator sends the review privately
and its whole-file pin separately. The filenames above are examples, not
matching keys. The register binds slot numbers and exact file contents.

## Recipient: check both files offline

From a reviewed LureBench source checkout (unreleased, POSIX, Python 3.11+),
set `inbox` to a trusted `0700` directory holding both regular, single-link
`0600` files. Follow the [private path rules](PILOT_REPLICATION.md#private-coordinator-follow-up);
avoid symlinks. Set `review_pin` and `intake_pin` to the whole-file digests
received from their respective sources, never hashes of the received copies.
Confirm with the desk which cutoff and update the register covers. An old
review paired with the old register can still match after both are superseded.
If currency is unknown, label the result historical, not current.

```sh
python3 -B -E -S -m lurebench.cli pilot-review "$inbox/received.json" \
  --expected-sha256 "$review_pin" --intake "$inbox/intake.json" "$intake_pin"
```

Exit 0 prints one JSON object: `schema` = `lure-pilot-intake-check-v1`,
`matched` = `true`, counts `attempts` and `supplements`, and the unchanged
replayed summary or addendum under `report`. No new identifiers or digests.
Without `--intake`, replay still prints only the report.

Both file pins and the plan must match. A missing, extra or duplicate row,
changed or swapped slot or pin, or wrong batch fails even if totals agree.
Any mismatch, invalid input or unsafe file gives **exit 2**, sanitized
stderr and no stdout. Compare the originals privately with both senders;
do not re-pin a mismatch to make it pass.

Keep files, pins and results private. Before reporting success, the command
rereads both files and writes neither; this is not an atomic snapshot. A match cannot detect
a return absent from both records or prove authorship, timing or field
performance. Checking both directions follows the source-tracing principle
in [GAO-20-283G, PDF pp. 24–25](https://www.gao.gov/assets/gao-20-283g.pdf#page=25),
not a mandate, endorsement or compliance test.
