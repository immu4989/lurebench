# Inspect probability bridge

**Unreleased source-branch feature.** This narrow offline bridge converts
**Inspect AI 0.3.291, JSON log version 2** into LureBench's
[external predictions](EXTERNAL_PREDICTIONS.md). It is not a general Inspect,
agent-transcript or `.eval` archive parser. Inspect is not a runtime dependency.
The separate [repeated-epoch profile](#individual-epochs-into-a-trial-study) below
feeds trial accounting rather than the single-outcome cache.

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
Repeated epochs use the separate profile below; abstentions are not mapped by
either Inspect profile. Do not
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

## Individual epochs into a trial study

**Unreleased; Inspect 0.3.291 JSON v2 only.** Use this separate bridge when a
classifier gives different probabilities across repeated attempts. It imports
each exact `(sample.id, sample.epoch)` into the existing
[finite trial grid](REPEATED_TRIALS.md), retaining supported native sample errors.
It never averages attempts into the text-keyed cache. This is not support for
arbitrary agent rewards, all Inspect failures, or population reliability estimates.

### Declare a plan before running Inspect

Approve the cohort, model/configuration, trial count and threshold first:

```sh
lurebench prepare-trials --dataset private-heldout.jsonl --task fraud \
  --detector-name 'your-provider/your-model' --context reviewed-config-and-study-id \
  --trials 3 --threshold 0.5 --out ./private-study
```

The model name must exactly equal Inspect's recorded `eval.model`. The count and
threshold above are examples, not recommendations for a deployment. Retain the
original plan privately. Before the run, embed this declaration in the Inspect
task's `metadata["lurebench"]`:

```json
{
  "schema": "lurebench-inspect-trials-v1",
  "task": "fraud",
  "scorer": "fraud_probability",
  "score_semantics": "positive_class_probability",
  "dataset_sha256": "<SHA-256 of exact private dataset bytes>",
  "plan_sha256": "<SHA-256 of exact private-study/plan.json bytes>"
}
```

The [declaration schema](../spec/inspect-trials-profile-v1.schema.json) checks
shape, not score meaning, run authenticity or when a plan was created. Configure
Inspect with the same epoch count, `retry_on_error=0`, `score_on_error=False`,
full sample logging and no cohort filtering. If continuing after sample errors
is part of the approved protocol, use `fail_on_error=False` to retain the full
grid. Do not change a finished log to remove an error or satisfy admission.

Admission requires a terminal `success` log with every planned case/epoch once,
the exact original plain-text input each time, the same unedited declaration and
matching counts. Inspect's run-level `success` can coexist with sample failures;
this bridge preserves those failures instead of interpreting it as a clean study.
Every ordinary sample must contain a finite selected positive-class probability.
A native sample error with string diagnostics and no scores becomes an `error`
with code `other`. Private messages and tracebacks stay in the original log;
their prose is not used to guess timeout, refusal or abstention semantics.

Missing epochs, aborted/partial runs, retries, fallbacks, invalidations, sample
limits, scored-and-errored samples, score edits, unscored/NaN sentinel values,
chat/attachment inputs and changed source bytes reject the whole conversion.
An absent score is not invented as an abstention. The vendor-neutral trial format
still supports explicitly reviewed abstentions and pending slots separately.

### Convert, replay, then evaluate

```sh
lurebench convert-inspect-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --log private-inspect.json --out ./inspect-trials
lurebench verify-inspect-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --log private-inspect.json --bundle ./inspect-trials
lurebench evaluate-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --outcomes inspect-trials/outcomes.json \
  --out trial-report.json
lurebench verify-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --outcomes inspect-trials/outcomes.json \
  --report trial-report.json
```

Conversion creates a new mode-0700 directory with two mode-0600 files:
`outcomes.json` preserves individual scores and errors in stable dataset/epoch
order; `conversion.json` binds the dataset, plan, complete original log and
outcomes bytes. Keep all original inputs. Reformatting a source log changes its
commitment, even when the probabilities are unchanged. Verification checks both
files byte-for-byte and never repairs them. It rejects extra/missing bundle files.

Conversion returns **0** for complete accounting without errors, **1** for valid
accounting with retained errors, **2** for invalid/unsupported input or I/O failure.
Read-only conversion verification returns **0** for exact reproduction (including
an error-filled study), **1** for a mismatch and **2** for invalid inputs. A zero
verification exit is not a performance or deployment pass. The separate trial
evaluation/replay commands retain their existing exit contracts.

Aggregate scorer summaries and epoch reductions are **not imported or validated**.
Their counts can represent reduced cases, not attempts. The bridge derives its
counts from individual rows and checks run totals/completion counts; it makes no
claim that ignored summary metrics are correct. Retaining the full log hash
preserves their identity without authenticating them.

Limits: dataset/log 64 MiB each, plan 64 KiB, outcomes 16 MiB; 1–10,000 cases,
2–100 epochs and at most 50,000 slots, plus strict JSON structural bounds. New
output files are private and non-overwriting. Rereads detect ordinary source or
verification-file changes, not an adversarial filesystem or atomic snapshot.
Trusted ancestors and hard-link support are required; an I/O failure can leave
an incomplete new bundle. Retain it and choose a fresh path, rather than editing
it into an apparent successful conversion.

No task import, provider call, attachment retrieval, label hiding or model execution
occurs. Names, IDs and unsalted hashes can remain sensitive. Epochs do not prove
independent trials, uncached execution, frozen model configuration or representative
sampling. Neither conversion nor replay establishes safety or government approval.
The pinned reference tests execute real no-model Inspect tasks with three epochs,
both with and without a deliberate sample error, and block network connections.
