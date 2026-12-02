# Bring your own detector predictions

**Unreleased source-branch feature; not in PyPI 0.11.0.** Compare a private
gateway, a vendor detector or a research classifier without installing its SDK,
sharing messages, handing LureBench its credentials, or rerunning paid inference.
This workflow is entirely local and uses only Python's standard library.

## Try the complete workflow without an account

From a reviewed LureBench checkout, in your development virtual environment
(installation may fetch build tooling; the tutorial itself makes no network calls):

```sh
python -m pip install -e .
python scripts/run_prediction_demo.py --out ./prediction-tutorial
lurebench verify-predictions --dataset ./prediction-tutorial/messages.jsonl \
  --predictions ./prediction-tutorial/candidate-predictions.json \
  --bundle ./prediction-tutorial/candidate
lurebench verify-panel --dataset ./prediction-tutorial/messages.jsonl \
  --plan ./prediction-tutorial/plan.json --report ./prediction-tutorial/report.json
```

Use a **new** output directory. The tutorial creates fixed, label-based synthetic
scores, not model measurements. Open `tutorial.json` in the matching unreleased
LureScope **Evidence JSON** viewer: it is explicitly labeled synthetic. Open
`candidate/import.json` to inspect intake counts and byte bindings. The hosted
viewer may not yet contain these source-branch changes.

## 1. Prepare a private, labeled dataset and declare the experiment

Use ordinary [LureBench JSONL records](../DATA.md), with unique record IDs and
nonblank text. Select the task, held-out cohort, detector configuration,
thresholds, sampling units and planned comparisons **before** seeing results.
Retain legitimate consent/access and resolve train/test leakage independently.

```sh
lurebench prepare-predictions --dataset heldout.jsonl --task fraud \
  --detector-name gateway-v2 --context reviewed-config-and-run-2026-11-08 \
  --out gateway-v2-predictions.json
```

The new mode-0600 template contains the exact dataset SHA-256, declared detector
name/context, record IDs and SHA-256 of each UTF-8 text. **No message bodies or
labels are exported.** IDs, unsalted hashes and detector names can nevertheless
be identifying; keep the template private. The template cannot score anything
by itself: your trusted integration uses the original messages locally.

`context` is your reviewed model/configuration/run identifier, **not** an API key.
It is self-reported, not a provider signature or proof of immutable model weights.

## 2. Fill predictions from your existing evaluation

Keep the outer fields and each row's `id` and `text_sha256` unchanged. Match
results by exact ID and confirm input text; do not join by row position. Only
change `status` and `score`:

```json
{"id":"case-001","text_sha256":"<unchanged 64-character digest>","status":"scored","score":0.91}
```

This row is illustrative, not a complete import document. The full document's
shape is in [the versioned JSON Schema](../spec/external-predictions-v1.schema.json).

| Status | Score | Meaning |
|---|---|---|
| `pending` | `null` | Template slot not completed; **import rejects it** |
| `scored` | finite number in `[0, 1]` | Declared positive-class probability |
| `abstained` | `null` | Explicit detector no-decision outcome, not a failed call |

For `fraud`, positive means fraud. For `provenance`, positive means AI-authored,
**not** fraud or maliciousness. A grader's correctness, safety, attack-success or
confidence-in-selected-answer score is not automatically a positive-class
probability. There is no guessed inversion, percentage rescaling or vendor mapping.
Review and test conversions outside this importer. A timeout, parse error or
missing export is not an abstention: leave it pending and repair the export.

This is a **vendor-neutral interchange**, not a general vendor log parser.
A separate [Inspect probability bridge](INSPECT_BRIDGE.md) now admits a narrow,
reference-tested 0.3.291 single-epoch JSON profile with explicit score semantics.
For repeated epochs, use its [separate trial-grid profile](INSPECT_BRIDGE.md#individual-epochs-into-a-trial-study),
not this single-outcome cache. Individual probabilities and supported native
sample errors remain distinct; reductions are not imported.
It does not convert generic correctness scores or support Promptfoo, garak,
Defender, other Inspect versions or arbitrary product exports.

## 3. Import and verify before analysis

```sh
lurebench import-predictions --dataset heldout.jsonl \
  --predictions gateway-v2-predictions.json --out gateway-v2-import
lurebench verify-predictions --dataset heldout.jsonl \
  --predictions gateway-v2-predictions.json --bundle gateway-v2-import
```

The importer validates **all** input before creating a new mode-0700 directory:

- `scores.json`: private, context-bound cache compatible with existing replay;
- `import.json`: private receipt with counts, source/cache digests and namespace,
  published last. It contains no per-record IDs, scores or message bodies.

Missing, extra or duplicate IDs, changed dataset bytes (including whitespace or
labels), mismatched text hashes, unknown fields, duplicate JSON keys, invalid
probabilities and incomplete rows fail closed. The import is all-or-nothing in
coverage; it never silently intersects IDs, refills scores or contacts providers.

Existing caches key by detector context and text, not by trial or row. Identical
text must therefore have identical outcomes, including abstention status.
Conflicts reject the import instead of choosing one or averaging stochastic
trials. Consistent duplicate text retains all original dataset observations but
shares a cache entry. Do not treat those entries as independent trials.

For genuinely repeated observations, use the separate [trial accounting workflow](REPEATED_TRIALS.md).
It preserves record/trial coordinates, different scores for repeated text, errors,
abstentions and pending work without entering a text-keyed cache. Its finite-grid
counts and pending-completion bounds are not population confidence intervals.

Namespace commits to the exact prediction file bytes, exact dataset bytes,
task and declared detector configuration. Reformatting/reordering the prediction
file changes its namespace, even if values are unchanged. This conservative
identity prevents accidentally reusing a different import, but **a namespace is
not an access-control or dataset-enforcement mechanism in downstream replay**.
Verify against the retained originals before comparison. Do not substitute
another dataset, task or experiment description.

Verification reconstructs the complete cache and receipt and requires exact byte
equality and exactly those two files. It is read-only. Exit codes: `0` for a
matching reproduction, `1` for different bytes, `2` for invalid/missing inputs.
It uses the same implementation, not an independent audit, and cannot establish
that the detector produced the claimed scores. Editing both inputs and artifacts
can produce a different internally consistent experiment.

## 4. Compare on the same held-out records

Import a baseline the same way. In your existing
[comparison plan](PAIRED_COMPARISON.md), use each receipt's exact name/namespace
and its cache path relative to the plan. Example descriptor (replace placeholders):

```json
{"id":"candidate","name":"gateway-v2","cache":"gateway-v2-import/scores.json","namespace":"<namespace from import.json>","threshold":0.5}
```

Then run `lurebench compare-panel --dataset heldout.jsonl --plan plan.json`.
Existing comparison, [grouped uncertainty](CLUSTER_UNCERTAINTY.md) and
[read-only replay](CACHE_SAFETY.md) accept these caches without provider callbacks.
The tutorial includes a complete runnable plan; do not pick its threshold or
synthetic lineage as a production default.

## Limits and failure handling

Intake permits 1–10,000 records, a 64 MiB regular dataset (existing 32 MiB line
limit), and a 16 MiB strict JSON prediction document. Existing JSON depth/node
limits also apply. JSON Schema checks only shape; runtime admission checks
source bindings, complete IDs and text consistency. No CSV coercion is performed.

Final files are published with private temporary files, fsync and exclusive
hard-link creation. Existing paths, including symlinks, are never overwritten.
The local filesystem must support hard links. Direct symlinks and observed
nonregular inputs are rejected, but ancestor directories must be trusted.
This is a single-writer workflow, not an adversarial-filesystem sandbox, atomic
filesystem snapshot, multi-file transaction or crash-durability guarantee.
An I/O failure may leave an incomplete **new** import directory. Preserve it for
diagnosis; use a different output directory and rerun from original inputs.
Never use a partial cache as a verified import.

Import/replay does not prove calibration, label quality, representative sampling,
model identity, causality, privacy, compliance or deployment safety. It produces
no new benchmark performance or superiority claim.
