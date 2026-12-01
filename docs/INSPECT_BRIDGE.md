# Inspect probability bridge

**Unreleased source-branch feature.** This narrow offline bridge converts
**Inspect AI 0.3.291, JSON log version 2** into LureBench's
[external predictions](EXTERNAL_PREDICTIONS.md). It is not a general Inspect,
agent-transcript or `.eval` archive parser. Inspect is not a runtime dependency.

Teams using Inspect can reuse explicitly declared per-message probabilities,
retain the original evidence, and compare private baseline/candidate predictions
without another inference call. Scores and model identities remain self-reported.

## Why the boundary is strict

[Inspect's log documentation](https://inspect.aisi.org.uk/eval-logs.html)
describes per-sample records and epoch reductions.
Its [scoring policy](https://inspect.aisi.org.uk/scoring-policy.html) distinguishes
abnormal outcomes. Our bridge therefore refuses incomplete or lossy conversion.
These sources do not endorse this project or establish government approval.

A correctness score such as `"C"`, an attack-success result, confidence in a
selected answer, or a grader reward is **not** a fraud probability. A number in
`[0,1]` does not establish that meaning either. Review the scorer and declare its
actual semantics before the run. The bridge checks the declaration, not whether
the model is calibrated or the declaration is truthful.

## Supported profile

Set this object in the Inspect task's `metadata["lurebench"]` **before running**:

```json
{
  "schema": "lurebench-inspect-probability-v1",
  "task": "fraud",
  "scorer": "fraud_probability",
  "score_semantics": "positive_class_probability",
  "dataset_sha256": "<SHA-256 of the exact private LureBench JSONL bytes>"
}
```

The [declaration schema](../spec/inspect-probability-profile-v1.schema.json) checks
shape only. Use `task: "provenance"` only for the AI-authored positive class,
not fraud. The named scorer must contain per-sample probabilities, not a summary
metric. Runtime admission requires:

- A successful 0.3.291 run, exactly one epoch, complete counts, and exactly one
  matching scorer summary with no reducer.
- Exact string IDs and plain-text sample inputs equal to the retained messages.
  No positional joins, chat flattening or numeric-ID coercion.
- Every selected probability present, finite and in `[0,1]`. No conversion of
  strings, booleans, percentages, nulls, refusals or errors.
- No failed/retried/invalidated/limited samples, model fallbacks, post-run edits,
  changed declarations, merged shards, early stopping or filtered cohorts.
- Any single-scorer identity-copy reduction exactly matches the individual
  probabilities. The bridge checks this copy; it never averages it.

A multi-scorer log without reductions can select the declared scorer; other scores
are not imported. Non-finite numbers anywhere reject under strict JSON admission.
Repeated epochs and abstentions require a separately reviewed workflow. Do not
delete rows or edit evidence merely to satisfy this profile. The vendor-neutral
interchange separately supports reviewed explicit abstentions.

## Convert and reproduce offline

The source checkout includes a **synthetic** SDK-serialized example. Its two
probabilities are fixtures, not measured model performance:

```sh
lurebench convert-inspect-predictions \
  --dataset tests/fixtures/inspect/messages.jsonl \
  --log tests/fixtures/inspect/probabilities.json \
  --out ./inspect-predictions.json

lurebench verify-inspect-predictions \
  --dataset tests/fixtures/inspect/messages.jsonl \
  --log tests/fixtures/inspect/probabilities.json \
  --predictions ./inspect-predictions.json

lurebench import-predictions \
  --dataset tests/fixtures/inspect/messages.jsonl \
  --predictions ./inspect-predictions.json --out ./inspect-import
```

Choose new output paths. Conversion writes one private mode-0600 predictions file
and prints a body/ID/score-free summary. It preserves the declared model name and
commits the complete log bytes and mapping declaration in the detector context.
Output order follows the dataset; reformatting the log changes its byte identity.

Verification reconstructs exact prediction bytes without rewriting files: exit
`0` match, `1` mismatch, `2` invalid/unsupported/missing input. Conversion returns
`0` on success or `2` on rejection. Existing files and symlinks are not replaced.
Identical text must have identical outcomes for the existing text-keyed cache;
stochastic conflicts are rejected, not averaged.

## Privacy, trust and limits

Local regular files only: log up to 64 MiB, dataset up to 64 MiB, 1–10,000 records,
predictions up to 16 MiB, plus strict JSON structural limits. No task import,
Inspect execution, attachment fetching, model loading, provider calls or rescoring
occurs in the converter.

Full logs may contain prompts, outputs, labels, credentials and internal paths.
Keep originals private: this is not a log-redaction tool. Converted predictions
omit transcripts and labels, but IDs, unsalted hashes, model names and scores may
still be sensitive. Ancestor directories must be trusted; there is no atomic
multi-file snapshot or adversarial-filesystem guarantee.

Versions and run identities are declarations, not authentication. A changed log
and dataset can form another internally consistent experiment. Conversion/replay
does not prove model identity, label quality, representative sampling, accuracy,
absence of leakage, operational safety or compliance. Blinding and trusted
preregistration are not enforced.

## Reference checks

Optional tests use pinned Inspect to read the fixture, regenerate its exact bytes,
and execute a synthetic task whose solver never calls a model. Ordinary tests and
installed-wheel checks need no SDK. See [fixture provenance](../tests/fixtures/inspect/README.md)
and the [verification record](VERIFICATION_2026_11_19.md). Other Inspect releases
require separate reference testing before support is claimed.
