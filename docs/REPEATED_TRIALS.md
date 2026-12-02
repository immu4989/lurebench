# Repeated-trial reliability

**Unreleased source-branch workflow.** Schedule a fixed case × trial grid, retain
every outcome, and inspect inconsistent binary decisions without a text-keyed
cache. This is offline accounting, not an inference runner or deployment gate.

An agency or vendor could review an approved classifier on private held-out
messages for repeated misses, occasional false alerts and failures to answer.
These are proposed uses, not documented deployments or procurement approval.

## Research and measurement target

[Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
distinguishes tasks from repeated trials and discusses consistency.
[NIST AI 800-3's overview](https://www.nist.gov/news-events/news/2026/02/new-report-expanding-ai-evaluation-toolbox-statistical-models)
distinguishes fixed-benchmark and generalized performance and explicit assumptions.
Our implementation reports **observations on a finite declared grid**, not a
GLMM, population confidence intervals, pass@k/pass^k estimators, or an independence
model. Neither organization endorses this project.

For two cases and two trials, `CC / WW` and `CW / WC` each have 50% correct
responses. The first has one always-correct case and no decision flips; the second
has no always-correct cases and flips on both. We count actual patterns rather
than raising a pooled average to a power.

## Try the synthetic demonstration

From a reviewed source checkout and development environment:

```sh
python scripts/run_trial_demo.py --out ./trial-demo
lurebench verify-trials --dataset ./trial-demo/messages.jsonl \
  --plan ./trial-demo/study/plan.json \
  --outcomes ./trial-demo/synthetic-outcomes.json \
  --report ./trial-demo/report.json
```

Choose a new directory. The fixed synthetic values deliberately retain a timeout,
an abstention and wrong decisions, producing `completed_with_errors`. They are not
model measurements. The original pending template stays untouched. Reproduction
can succeed for an error-filled study: matching evidence is not a performance pass.

## 1. Declare before observing

Approve the data, task, cohort, configuration, threshold and trial count before
seeing results. Three trials below are a workflow example, not a statistically
justified deployment recommendation:

```sh
lurebench prepare-trials --dataset private-heldout.jsonl --task fraud \
  --detector-name reviewed-detector --context reviewed-config-and-study-id \
  --trials 3 --threshold 0.5 --out ./private-study
```

The new mode-0700 directory contains mode-0600 `plan.json` and `outcomes.json`.
The plan binds exact dataset bytes, model/configuration labels, threshold and
trial count. The template has IDs, text digests and every scheduled slot, but no
bodies or labels. IDs and hashes may still identify data. Context must be a
non-secret configuration identifier, not a provider key.

Retain the plan with an independent reviewer if preregistration matters. A hash
does not establish when it was created. Blinding, immutable configuration, fresh
execution and isolated trial state are not enforced.

For an approved outside evaluator, the separate
[repeated-trial handoff](LABEL_WITHHELD_HANDOFF.md#repeated-trial-handoff) exports
opaque IDs and exact message text while retaining labels, source metadata and the
original plan privately. It rejoins every returned slot, including explicit errors
and pending work, without a text-keyed cache. This is field withholding, not
anonymization, secure transport or proof of independent blind execution.

## 2. Account for every slot

Copy the pending template. Preserve the plan digest, IDs, text digests and integer
trial indices. Change only `status`, `score` and `error_code`:

| Status | Score | Error code | Meaning |
|---|---|---|---|
| `scored` | finite probability in `[0,1]` | `null` | Observed classifier response |
| `abstained` | `null` | `null` | Explicit no-decision response |
| `error` | `null` | `timeout`, `invalid_output`, `unavailable` or `other` | Execution failure |
| `pending` | `null` | `null` | Unfinished or unrecorded slot |

For `fraud`, positive means fraud. For `provenance`, it means AI-authored, not
malicious. Generic correctness/reward scores are not classifier probabilities.
A score equal to the threshold is a positive decision.

Every ID × trial coordinate must appear exactly once. Do not delete failures,
label missing results abstentions, replace failures with successful retries, or
present cached scores as fresh observations. Declare system-level retry behavior
in the frozen protocol and retain its logs; the tool cannot authenticate attempts.
Free-form error messages are excluded; retain sensitive diagnostics separately.

Identical text may have different outcomes here; observations remain separate.
That does not make repeated text, shared lineage or sequential trials independent.

## 3. Evaluate and reproduce

```sh
lurebench evaluate-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --outcomes observed-outcomes.json \
  --out trial-report.json
lurebench verify-trials --dataset private-heldout.jsonl \
  --plan private-study/plan.json --outcomes observed-outcomes.json \
  --report trial-report.json
```

Evaluation retains a private report even for missing work or failures:

- Exit `0`: `completed` accounting without pending/error rows. Wrong predictions
  and abstentions may still exist. **Not a deployment pass.**
- Exit `1`: `incomplete` when any slot is pending; otherwise
  `completed_with_errors` when errors exist.
- Exit `2`: invalid evidence or I/O failure; no valid new report is established.

Verification is read-only: `0` exact reproduction, `1` different report bytes,
`2` invalid/missing source evidence. Even report whitespace changes mismatch.
Changed input bytes change bindings. Retain originals and use new output paths.

## Interpret the quantities together

Read status/error counts, per-trial confusion counts, observed scored fraction,
correct responses divided by all planned slots, and answered-only accuracy
together. An empty scored denominator is `null`, not zero or perfect accuracy.
Answered-only accuracy can be selection-biased. With pending work, fractions
describe evidence **so far**, not final results.

Case-level quantities include all-trials-correct responses, all-trials-scored,
any wrong response, any no-decision, threshold decision flips, and class-specific
error events. Known abstentions/errors are no-decisions, not invented binary
predictions. All-error studies therefore have no observed misclassifications but
zero correct responses, no answered-only accuracy, and an explicit error state.

Bounds cover **pending slots only**: each could finish correct, wrong, abstained
or errored. Recorded no-decisions are not imputed. Bounds coincide when nothing
is pending and are `null` for an absent class. They are not confidence intervals
and do not describe unseen cases or future trials.

Human-assisted triage may intentionally abstain. The “correct binary response”
quantity does not judge that workflow; assess analyst routing, cost and outcomes
separately in an approved operational pilot.

## Contracts, privacy and limits

[Plan](../spec/trial-plan-v1.schema.json),
[outcomes](../spec/trial-outcomes-v1.schema.json) and
[report](../spec/trial-report-v1.schema.json) schemas describe shape. Runtime
admission additionally checks source bindings, full coverage, types and budgets.
Replay checks every derived report byte.

Limits: 1–10,000 records, 2–100 trials, 50,000 slots; dataset 64 MiB, plan 64 KiB,
outcomes 16 MiB, report 1 MiB, plus strict JSON structural limits. Long IDs can
reach byte limits below the slot limit. No silent sampling, intersection,
provider fallback or automatic retries occurs.

Outputs are private and never overwritten. I/O failure may leave an incomplete
**new** directory; retain it for diagnosis and use another path. Trusted ancestors
and hard-link support are required. No atomic multi-file snapshot, hostile-filesystem
or crash-durability guarantee is made.

Reports exclude bodies, IDs and per-case scores but are not anonymous or
differentially private. Small counts, configuration names and unsalted digests may
be sensitive. Replay is same-implementation reproduction, not authentication,
label review, representative sampling, calibration, future reliability, safety
or government certification.

The separate [Inspect repeated-epoch bridge](INSPECT_BRIDGE.md#individual-epochs-into-a-trial-study)
now admits a declared 0.3.291 complete-grid JSON profile, including native sample
errors without scores. It preserves individual outcomes and binds the original
log, rather than importing reduced summaries. Partial runs, unscored sentinels,
limits and other unsupported failure semantics reject; they are not dropped or
invented as abstentions. The matching local LureScope source now displays
`lurebench-trial-report-v1` with per-trial counts, coverage and reported case
patterns, checking displayed arithmetic and necessary aggregate constraints.
It does not rehash source files or recover case membership, authenticate the
report or approve deployment. Retain this evidence beside an approved pilot and
use the CLI verifier, not a browser badge.

## Compare a baseline and candidate without cancelling changed cases

**Unreleased descriptive change review.** Two classifiers can each answer half
of the attempts correctly while failing on entirely different cases. Compare
their full case-level patterns, not only the aggregate accuracy:

```sh
python scripts/run_trial_comparison_demo.py --out ./trial-change-demo
lurebench verify-trial-comparison --dataset trial-change-demo/messages.jsonl \
  --baseline-plan trial-change-demo/baseline/plan.json \
  --baseline-outcomes trial-change-demo/baseline-observed.json \
  --candidate-plan trial-change-demo/candidate/plan.json \
  --candidate-outcomes trial-change-demo/candidate-observed.json \
  --report trial-change-demo/comparison.json
```

This fixed synthetic demonstration has two cases, two trials each and 50%
answered accuracy on both sides. One previously always-correct case becomes
always wrong, while another recovers. The comparison records both; there is no
net-improvement shortcut and no real detector was tested.

For your own approved experiment, prepare each side with `prepare-trials` before
observing outcomes, retain the plans and record every slot. Use the **same exact
dataset, task, threshold and trial count** on both sides; detector/context labels
may differ. Threshold tuning and changed cohorts require separate reviewed
designs. Convert supported Inspect logs separately if appropriate, retaining their
original logs and conversion bindings. Then run:

```sh
lurebench compare-trials --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline-observed.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate-observed.json \
  --out trial-comparison.json
lurebench verify-trial-comparison --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline-observed.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate-observed.json \
  --report trial-comparison.json
```

The command reconstructs both runs through the existing strict evaluator from
private local snapshots; it never trusts supplied report totals. Missing,
duplicate, unknown, malformed or wrongly bound slots reject the comparison.
Explicit `pending` slots remain part of the full grid. Errors and abstentions
remain distinct in the per-case counts and aggregate accounting.

The report retains each case ID, task-specific expected label, both counts of
correct/wrong/abstained/error/pending attempts, and observed pattern changes.
It also records separate positive/negative-class change counts and all nine
`absent`/`present`/`unresolved` transitions for five features:
all-trials-correct, all-trials-scored, any wrong response, any no-decision and
decision flips. A feature is unresolved when different completions of pending
slots could change its truth. It is never guessed from the average score.

New and removed wrong-response, no-decision and flip patterns, and lost/gained
all-trials-correct cases, are counted separately. These categories **overlap**;
their sum is not the number of cases. An abstention may be useful in an approved
human-review workflow, and a consistently wrong model has no decision flips.
Do not interpret any one category as a universal better/worse ranking.

Cases are matched by exact identity. **Trial ordinals are not paired across
runs**: index 2 is not evidence of shared random seeds, matched execution
conditions or an independent replicate. Reordering trial indices within a case
cannot change its pattern comparison, though the exact source-byte bindings
change. Identical sources can be replayed; they are not a new experiment.

This is finite-grid description, not a significance test, confidence interval,
causal estimate, generalized accuracy model or deployment gate. The distinction
between fixed-benchmark and generalized performance follows the measurement
boundary discussed in [NIST AI 800-3](https://www.nist.gov/publications/expanding-ai-evaluation-toolbox-statistical-models);
no implementation of its mixed-effects model or NIST endorsement is claimed.

Comparison exit **0** means complete accounting without recorded execution errors,
even if new wrong-response patterns exist. Exit **1** means either side is pending
or contains errors; a valid report is retained. Exit **2** means invalid input or
I/O failure. Verification returns **0** only for exact report bytes, **1** for a
mismatch, **2** for invalid input, and never repairs the report. Matching an
error-filled report is not a performance pass.

[The schema](../spec/trial-comparison-v1.schema.json) checks shape only. Original
dataset, both plans and both outcome files are needed for source reconstruction.
Bounds remain 1–10,000 cases, 2–100 trials and 50,000 slots **per side**; dataset
64 MiB, each plan 64 KiB, each outcome file and the comparison report 16 MiB,
plus strict JSON structural limits. Large IDs can reach byte limits earlier.
No model framework, task execution, provider calls or scoring cache is used.

Outputs are private, create-only files; temporary snapshots use private local
storage and are removed after reconstruction. Rereads detect ordinary concurrent
source/report changes, not atomic capture, hostile writers or changes after the
check returns. Trusted ancestors and local hard-link support are required.
IDs, labels, model contexts and unsalted hashes can be sensitive: this is not a
redacted or anonymous publication format. LureScope's repeated-trial browser view
accepts individual trial reports, **not this comparison schema**; use the CLI.

### Detect frequency changes within already-failing cases

An existing failure may become more frequent without changing an “any wrong
response” flag. For example, `CCCW / CWWW` becoming `CWWW / CCCW` leaves both
aggregate accuracy (50%) and every binary case pattern unchanged, but exchanges
one wrong response for three on the first case. Recoveries on another case must
not hide that change. An opt-in **v2** report adds this descriptive detail:

```sh
python scripts/run_trial_comparison_demo.py --count-changes --out ./trial-frequency-demo
lurebench verify-trial-comparison --dataset trial-frequency-demo/messages.jsonl \
  --baseline-plan trial-frequency-demo/baseline/plan.json \
  --baseline-outcomes trial-frequency-demo/baseline-observed.json \
  --candidate-plan trial-frequency-demo/candidate/plan.json \
  --candidate-outcomes trial-frequency-demo/candidate-observed.json \
  --report trial-frequency-demo/comparison.json
```

The tutorial uses fixed synthetic scores, not a detector. For actual approved
evidence, add `--count-changes` to the existing `compare-trials` command. No new
inputs, inference calls, dependencies, threshold search or automatic retries are
introduced. The equal task, threshold, cohort and scheduled trial-count checks
still apply. Verification selects v1/v2 from the bounded strict report schema,
then reproduces all content from the original sources, not the supplied totals.

For each case, v2 adds `count_changes` for correct, wrong, abstained, error and
combined no-decision counts. Each reports an integer candidate-minus-baseline
range and its direction. If `b` and `c` are the known baseline and candidate
counts, and `pb` and `pc` their pending slots, the range is:

```text
lower = c - (b + pb)
upper = (c + pc) - b
```

`increased` means every allowed completion has a strictly positive difference;
`decreased` means every completion is strictly negative; `unchanged` requires
both bounds to be zero. All other ranges are `unresolved`, including `[0, 2]`
or `[-2, 0]`: a possible change is not a demonstrated change. An incomplete study
can still have a definite direction when known counts exceed all possible
pending reversals. Already recorded abstentions/errors remain distinct terminal
outcomes; only pending slots vary. Error reductions do not cancel abstention
increases, and neither is automatically an operational benefit or harm.

`count_change_summary` counts cases in each direction separately for each metric;
`count_changes_by_expected_class` retains the same counts by task-specific class
and the number of cases in each class. Empty classes have zero cases, not evidence
of zero future harm. Directions partition cases **within** a metric, not across
metrics: no-decision contains both abstention and error, and correct/wrong changes
can overlap. Reported differences are counts at an equal fixed trial count, not
estimated future response probabilities or severity-weighted losses.

The bounds are sharp **marginal** bounds over unrestricted terminal completions
of the two recorded grids: each endpoint is attainable for that one metric.
Endpoints for different metrics need not be jointly attainable. No pairing of
trial indices, independence model or shared execution state is inferred, even
when sources have identical bytes. These are not confidence intervals, p-values,
or a causal attribution to a model change. The fixed-benchmark/generalized
performance distinction in [NIST AI 800-3](https://www.nist.gov/publications/expanding-ai-evaluation-toolbox-statistical-models)
motivates that limit; this is not its statistical-model implementation.

Without the flag, `compare-trials` still produces byte-compatible **v1** reports.
Existing v1 evidence remains replayable; v2 uses a separate
[shape schema](../spec/trial-comparison-v2.schema.json) and requires the matching
unreleased producer. Unknown schemas or malformed JSON reject (exit 2); altered
valid report content fails exact replay (exit 1). Exit 0 from comparison still
means completed accounting, **not** no regressions or deployment approval. Source
and output budgets, create-only private files, sensitive case IDs and labels,
and read-only replay are unchanged. Added fields may reach structural/byte limits
earlier; oversized reports fail before publication. Neither comparison version
is supported by LureScope's browser evidence view.
