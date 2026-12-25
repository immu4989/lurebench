# Private reference-label review bundle

**Unreleased source-branch workflow.** Use one eight-file directory to replay
one retained LureBench report offline. Choose `--kind sensitivity` for
[count differences](LABEL_SENSITIVITY.md) or `--kind rates` for
[class-conditional rate differences](LABEL_RATES.md). Replay needs no detector,
credentials or network. For operational groups, use the
[nine-file trial bundle](TRIAL_REVIEW_BUNDLE.md).

**Keep the whole directory private.** It contains raw messages, labels, IDs,
metadata, detector context and reviewer evidence. Nothing is redacted or
encrypted. This is not a [label-withheld handoff](LABEL_WITHHELD_HANDOFF.md).
Do not publish it, upload it to a browser or send it to a label-blind supplier.
Keep CLI output private too: counts and digests can identify a study.

## Try both kinds offline

From the LureBench checkout with its development environment active, choose a
new output directory:

```sh
python scripts/run_label_review_demo.py --out ./private-demo
lurebench verify-label-review --kind sensitivity --bundle ./private-demo/sensitivity
lurebench verify-label-review --kind rates --bundle ./private-demo/rates
```

Expect exit 0 and `matches_replay: true` for both relocated synthetic bundles:
five records for sensitivity, four for rates, two trials per record in each.
The demo also adds one space to each disposable report copy. The JSON value
stays the same, but both byte checks fail (`copy_mismatch_detected: true` in
`private-demo/demo.json`). Verify each subdirectory, not the demo root.

## Export a retained report

Use the six exact inputs to `compare-label-sensitivity` or `compare-label-rates`
and its original report. Both fraud plans must agree on dataset bytes, threshold
and trial count. Include every case in the two-reviewer evidence and every
scheduled outcome in each grid. Explicit pending rows are valid; missing rows
are not. These examples assume both reports used the same inputs:

```sh
lurebench export-label-review --kind sensitivity --include-private-source \
  --dataset private-heldout.jsonl --evidence private-label-evidence.json \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline/outcomes.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate/outcomes.json \
  --report private-label-sensitivity.json --out review-sensitivity

lurebench export-label-review --kind rates --include-private-source \
  --dataset private-heldout.jsonl --evidence private-label-evidence.json \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline/outcomes.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate/outcomes.json \
  --report private-label-rates.json --out review-rates
```

Spell out each option. The acknowledgement is required even for synthetic
inputs. Use a new path in an existing trusted parent. Export checks exact report
bytes before creating output and writes `manifest.json` last. It records the
kind, byte counts and SHA-256 digests of the seven other files. Export replays
the finished bundle and checks its manifest digest against the captured study.
Expect `files: 8`. Retain the export's `manifest_sha256` separately.

## Transfer and verify

1. Approve the recipient, data and protected transport separately. Preserve
   names, bytes and private permissions (POSIX directory 0700, files 0600).
   Mode bits do not check all ACLs. Use trusted, idle directory ancestors;
   capture is not atomic. Neither the bundle nor its parent may be a symlink.
2. Transfer exactly these regular files, with no extras or subdirectories:
   `dataset.jsonl` (64 MiB maximum), `baseline-plan.json` and `candidate-plan.json`
   (64 KiB each), `baseline-outcomes.json`, `candidate-outcomes.json`,
   `evidence.json` and `report.json` (16 MiB each), and `manifest.json` (16 KiB).
3. Run `lurescope check-review-transfer` with the intended `--kind` and separately
   protected export digest as `--expected-manifest-sha256` (see LureScope's
   `docs/REVIEW_TRANSFER.md`). Never take the expected digest from the delivery.
   Stop on mismatch. This checks bytes, not report calculations.
4. Run the matching `verify-label-review` command above with the received
   directory as `--bundle`. Supply the intended kind explicitly. Verification
   needs no original paths and leaves retained files unchanged. Compare the
   verification receipt's manifest digest with your protected record again.

LureBench exit codes:

- **0**: exact replay. Verification reports both `report_matches` and
  `manifest_matches` as true.
- **1** (verify only): readable, bounded report or manifest mismatch, including
  empty or malformed bytes or selecting the other valid kind. Check both flags.
- **2**: invalid arguments or sources, unsafe layout, access or size failure,
  observed changes, or failed export. A mismatched report blocks export before
  output exists. A write failure may leave a private partial directory. Preserve
  it and retry at a new path; never repair the evidence in place.

## Interpretation checklist

- Check custody and reviewer independence separately. A consistent rewrite of
  sources, report and manifest can pass replay. Hashes do not authenticate
  origin, time or execution.
- Check `review_coverage` (under `reference_report` for rates), disagreements,
  pending work, abstentions and execution errors. Replay can pass with incomplete
  review. Keep all existing stop conditions.
- Compare candidate minus baseline under stored labels, observed outcomes and
  possible completions. For rates, read no-decisions alongside false positives
  and false negatives. An absent class is not a zero rate. Do not divide
  separate count extrema to infer rates.
- Treat bounds as marginal for this finite cohort. Endpoints need not hold
  together. They are not confidence intervals, adjudication or permission to
  deploy or disclose the data.
