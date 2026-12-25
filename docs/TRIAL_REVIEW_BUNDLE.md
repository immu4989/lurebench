# Private repeated-trial review bundle

**Unreleased source-branch workflow.** Give an approved independent reviewer the
exact inputs needed to reproduce one operational-group comparison, in one fixed
directory. No original absolute paths, model access, credentials or network are
needed for verification. This reproduces supplied evidence; it does not rerun a
detector or prove that the claimed experiment occurred.

**The entire bundle is private. It contains raw message bodies, truth labels,
original identifiers, metadata and declared detector context.** It is not the
[label-withheld evaluator handoff](LABEL_WITHHELD_HANDOFF.md). Never send it to a
supplier who should not see labels, publish it as a GitHub artifact, or upload it
to the browser demo. Obtain separate approval for the data, reviewer and transport.
Nothing is redacted, anonymized or encrypted; mode bits are not a full ACL audit.

## Why retain the inputs together?

The [group comparator](REPEATED_TRIALS.md#compare-operational-groups-across-runs)
needs seven original inputs plus the retained report. A report or chart alone
cannot reproduce group membership, pending work or same-case changes. This bundle
copies those exact eight files under fixed names and binds them in a ninth file.
It follows the reproducible-artifact motivation in
[Google's experimentation guidance](https://developers.google.com/machine-learning/managing-ml-projects/experiments),
not a Google standard, endorsed integration or independent validity assessment.

## Export a completed comparison artifact

First produce and retain a comparison using `compare-trial-slices`. Its execution
may be incomplete or contain errors; those facts are preserved rather than hidden.
Spell out every option: `export-trial-review` rejects abbreviations. Even for
synthetic data, use the full `--include-private-source` flag to acknowledge
inclusion of the entire labeled source:

```sh
lurebench export-trial-review --dataset approved-private.jsonl \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline-observed.json \
  --baseline-slices baseline-slices.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate-observed.json \
  --candidate-slices candidate-slices.json --report private-group-comparison.json \
  --out private-review --include-private-source
```

The destination must not exist; its parent must already exist and be trusted.
Export first reconstructs the comparison and requires the supplied report's exact
canonical bytes to match. It does **not** silently repair, normalize or regenerate
an altered report. The originals are not changed. New directories use mode 0700
and files 0600 on POSIX systems.

```text
private-review/
  dataset.jsonl
  baseline-plan.json
  baseline-outcomes.json
  baseline-slices.json
  candidate-plan.json
  candidate-outcomes.json
  candidate-slices.json
  report.json
  manifest.json
```

The manifest records fixed filenames, byte counts and SHA-256 digests, not original
paths or commands. Export writes it last, replays the finished directory and checks
its manifest digest against the one computed from the captured study. A different
study fails this check even if it replays successfully on its own.

Retain the successful export's `manifest_sha256` separately from the bundle.
Publication is not atomic. An I/O failure can leave a private partial directory;
preserve it for investigation and retry at a new path.

## Verify after approved private transfer

First run `lurescope check-review-transfer --kind groups` with the received
directory and independently retained export digest (see LureScope's
`docs/REVIEW_TRANSFER.md`). Stop on mismatch. For source replay, use a reviewed
compatible LureBench installation:

```sh
lurebench verify-trial-review --bundle private-review
```

Compare the returned manifest digest with the independently protected export
digest again. The directory can be relocated. No original paths are consulted. The
verifier admits exactly the nine fixed filenames, reads bounded regular files,
checks private mode bits on POSIX, reconstructs the comparison from its seven
sources, and checks both exact report and manifest bytes. Verification is read-only.
Symlinks, extra or missing entries, nonregular files, invalid source evidence and
ordinary observed changes reject. A manifest never supplies file paths or code to
execute. There is no archive extraction or automatic retrieval of missing files.

The dataset is capped at 64 MiB; each outcomes file and report at 16 MiB; each plan
and slice declaration at 64 KiB; and the manifest at 16 KiB. Existing semantic
limits of 10,000 records, 100 trials and 50,000 observations per study still apply.
These limits do not make an untrusted filesystem or a hostile Python environment
safe. Use quiescent evidence under trusted directory ancestors.

Exit **0** means exact reproduction, even for incomplete/error-filled studies or
bad detector performance. Exit **1** means readable bounded report/manifest bytes
do not match reconstruction (including malformed JSON in either). Exit **2**
means invalid sources, unsafe layout, access/size failure or invalid arguments.
The CLI prints bounded verification metadata, not raw messages, labels or paths;
counts and hashes can still be identifying. Keep its output private too.

An author can consistently rewrite sources, recompute the report and update the
manifest. Such a self-consistent bundle can pass: these hashes are **not** a
signature, trusted timestamp, authenticated origin, independent execution proof
or preregistration. Review code/runtime identity and evidence custody separately.
The command does not establish fairness, sampling adequacy, model quality,
government acceptance or deployment permission. The structural manifest schema
does not replace semantic replay.

The matching source-branch LureScope v4 capability profile runs 13 probes,
including private trial review and [private label review](LABEL_REVIEW_BUNDLE.md).
The probes test the producer. The transfer check tests the delivered bytes.
Neither replaces source replay.

For visual inspection, open only `report.json` in LureScope's local Evidence
JSON viewer. It remains reported/unverified: the browser does not verify the
directory or inherit a CLI replay result.

## Synthetic tutorial

```sh
python scripts/run_trial_review_demo.py --out ./private-review-demo
lurebench verify-trial-review --bundle ./private-review-demo/review
```

The fixed fixture preserves a newly worsened case despite pooled improvement,
an empty declared group and pending work. It makes no model/provider calls and
uses no actual messages. Verification can pass while `study_state` is `incomplete`.
