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

## Examine operational groups without dropping difficult cases

The unreleased `prepare-trial-slices`, `evaluate-trial-slices` and
`verify-trial-slices` commands add an exhaustive, mutually exclusive partition
of the same study. An assessor can inspect declared language or channel groups
instead of relying only on pooled performance.

This design is informed by the [NIST AI RMF Playbook's Measure guidance](https://airc.nist.gov/airmf-resources/playbook/measure/),
which recommends context-relevant disaggregated evaluation and examination of
failure concentrations. This finite-grid accounting is an implementation choice,
not a NIST requirement, endorsement, fairness test or compliance certification.
Consult affected communities and domain/privacy experts when choosing groups.

Declare expected categories **before observing results**; retain the declaration
with an independent reviewer if timing matters. The tool cannot prove prior
registration or prevent outcome-driven selection. It never infers attributes.

```sh
lurebench prepare-trial-slices --dataset private-heldout.jsonl \
  --plan private-study/plan.json --field meta.reviewed_language \
  --value en --value es --value fr --out private-slices.json
lurebench evaluate-trial-slices --dataset private-heldout.jsonl \
  --plan private-study/plan.json --slices private-slices.json \
  --outcomes observed-outcomes.json --out private-slice-report.json
lurebench verify-trial-slices --dataset private-heldout.jsonl \
  --plan private-study/plan.json --slices private-slices.json \
  --outcomes observed-outcomes.json --report private-slice-report.json
```

Supported selectors are `language`, `channel`, `typology`, `source`, `generator`,
or one explicit `meta.key` (ASCII letter followed by up to 63 letters, digits or
underscores). Declare 1–32 distinct nonblank values, each at most 256 characters
without controls. Matching is exact and case-sensitive; no trimming, translation,
normalization, automatic group discovery or demographic inference is performed.
Top-level fields come from the original JSONL: an omitted `language` stays
missing even though the ordinary record loader supplies an English default.

Every record belongs to exactly one group:

- **Declared:** its supplied value matches an expected category.
- **Missing:** the field is absent or explicitly null.
- **Invalid:** a supplied value is not a bounded nonblank string.
- **Unlisted:** a valid string is not among the expected categories. Its actual
  value is not copied into the report.

Expected categories with no records remain present as `no_records`, with zero
counts and null rates. A declared string literally named `missing` cannot collide
with the missing bucket. Invalid Lure records still reject under ordinary intake
rules; the invalid bucket does not waive those rules.

Each group retains attempts, confusion counts, per-trial counts and case-pattern
completion bounds. Errors, abstentions and pending work remain distinct, and the
ordinary whole-study report is embedded unchanged. Counts partition records and
observations; distinct-text counts and rates must **not** be summed. This is one
partition, not intersecting-group analysis or a search for the worst group.
Tiny groups, dependent observations and unrepresentative cohorts cannot establish
population disparities, fair treatment, uncertainty or operational safety.

Study `state` describes execution completeness, not metadata coverage.
Evaluation exits **0** only when work is `completed`, every record matches a
declared value, and every declared category has at least one record; it exits
**1** for unfinished/error work or any of those coverage gaps, retaining the
report. This is not a sample-adequacy or performance gate: even a fully observed
study with all predictions wrong can exit 0. Exact verification exits **0** for
matching evidence (including failed/incomplete studies), **1** for mismatches
and **2** for invalid inputs. Preparation exits 0 on success; invalid arguments,
inputs or unsafe existing outputs exit 2.

Plans and reports are create-only mode-0600 files. Inputs are captured in private
temporary directories and checked again for ordinary changes, not atomically
captured on a hostile filesystem. Limits remain 10,000 records, 100 trials and
50,000 observations; slice plans are at most 64 KiB and reports 16 MiB. Packaged
JSON Schemas describe shapes; exact source reconstruction remains separate.

Keep these reports **private**. Although they exclude bodies, IDs and unlisted
attribute values, declared categories, small counts, context labels and hashes
may identify people. There is no suppression, encryption or permission to publish
sensitive groups. Independent review of data rights and disclosure risk remains
necessary. The matching unreleased LureScope source branch displays this
single-study slice report with every group visible and neutral reported/unverified
status. Its aggregate consistency checks cannot recover membership or authenticate
hashes; keep source-based CLI replay separate. Its 8 MiB browser intake is smaller
than the producer's report allowance. Cross-run group comparisons also have an
unreleased unverified display; source replay remains a separate CLI check.

Try the synthetic counterexample in a new private directory:

```sh
python scripts/run_trial_slice_demo.py --out ./trial-slice-demo
```

Its fixed scores produce 80% answered-only accuracy overall, 0% in one declared
group, an empty expected group, a missing attribute, an error and unfinished work.
These are deliberately constructed fixtures, not measured language performance.
No model, provider, network call or live data is used.

## Compare operational groups across runs

Unreleased `compare-trial-slices` and `verify-trial-slice-comparison` reconstruct
the two complete studies and their group declarations from **seven original
inputs**, not previously saved reports. This extends the same-case comparison
below with operational groups, not with statistical significance or a winner.

[Barocas et al., Designing Disaggregated Evaluations of AI Systems](https://arxiv.org/abs/2103.06076)
discuss how evaluation design choices affect interpretation and the importance
of documenting those choices. Our implementation makes cohort and group-definition
matching explicit; this is a descriptive engineering choice, not an implementation
of a causal, statistical or fairness-certification procedure from that paper.

Both studies must bind the **same exact dataset bytes**, task, threshold and trial
count. Prepare each study's slice declaration before observing its outcomes, with
the same field and the same ordered values. Different detector names/contexts are
allowed, but these declarations do not prove matched execution conditions. Even
an innocuous reordering of category declarations rejects: retain the reviewed
definition rather than silently rewriting it during comparison.

For example, after preparing `baseline/plan.json` and `candidate/plan.json` using
`prepare-trials`, declare the same groups against each plan:

```sh
lurebench prepare-trial-slices --dataset private-heldout.jsonl \
  --plan baseline/plan.json --field meta.reviewed_language \
  --value en --value es --value fr --out baseline-slices.json
lurebench prepare-trial-slices --dataset private-heldout.jsonl \
  --plan candidate/plan.json --field meta.reviewed_language \
  --value en --value es --value fr --out candidate-slices.json
```

Retain every scheduled outcome from each approved run, then compare and reproduce:

```sh
lurebench compare-trial-slices --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline-observed.json \
  --baseline-slices baseline-slices.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate-observed.json \
  --candidate-slices candidate-slices.json --out private-group-comparison.json
lurebench verify-trial-slice-comparison --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json --baseline-outcomes baseline-observed.json \
  --baseline-slices baseline-slices.json \
  --candidate-plan candidate/plan.json --candidate-outcomes candidate-observed.json \
  --candidate-slices candidate-slices.json --report private-group-comparison.json
```

Each declared, missing, invalid and unlisted group retains both sets of outcome
counts and case-pattern completion bounds. It also reports pattern transitions,
new/recovered case patterns, and counts of cases whose correct/wrong, abstention,
error or no-decision frequency increased, decreased, stayed unchanged or remains
unresolved. Class-conditional counts retain the declared task's positive class.
Direction counts come from each case's marginal pending-completion bounds; there
is no trial-by-trial randomization assumption or pooled-score substitution.

A higher pooled accuracy or unchanged group average cannot cancel a newly
worsened case. Conversely, a decrease in wrong answers accompanied by more errors
is not automatically an improvement. Pattern-change categories overlap; do not
sum them into a single number of harmed cases. Empty groups stay `no_records`,
with null rates and zero observed changes—not evidence of absence of harm.

The output excludes individual case IDs, message bodies and raw unlisted values.
Use `compare-trials --count-changes` separately if an authorized assessor needs
the private case-level detail. Group values, small counts, model/context labels
and source hashes remain potentially identifying; nothing here permits public
disclosure. There is no suppression or automatic inference of attributes.

Comparison exits **0** for completed work with all records in declared groups and
no empty declared groups; otherwise it exits **1** while retaining valid evidence.
It is **not** an improvement or acceptance gate: a fully observed bad classifier
can exit 0. Exact replay exits 0 for matching bytes and 1 for differing readable,
bounded report bytes (even if their JSON is damaged). Invalid source evidence,
unsafe/unreadable files and size-limit violations exit 2. Mismatched cohorts,
study controls or partitions and malformed
grids reject with 2; there is no intersection, silent omission or denominator repair. Both
commands are offline, use private temporary snapshots, check ordinary input
changes, refuse overwrite, and cap retained reports at 16 MiB. The existing
50,000-observation limit applies to each study separately.

Try the independent synthetic counterexample in a new private directory:

```sh
python scripts/run_trial_slice_comparison_demo.py --out ./group-change-demo
```

Its fixed scores improve pooled answered-only accuracy from 25% to 75%, while
one group remains at 50% and contains both a newly worsened and a recovered case.
An expected empty group, missing metadata and pending work remain visible. This
is not a model performance result. The matching unreleased LureScope browser
displays this report with separate new/removed-wrong cases, within-case frequency
directions and class counts. It checks necessary aggregate consistency, not source
hashes or membership; run the verifier above against all retained inputs. The
browser's 8 MiB intake limit is smaller than the producer's report allowance, and
the v3 nine-probe compatibility profile includes a finite producer comparison
check, separate from browser validation and public-release support. See the
[reviewer guide](https://github.com/immu4989/lurescope/blob/feat/lurepermit-lurerange/docs/EVIDENCE_EXPLORER.md#cross-run-operational-group-comparison-claims).

## Try the synthetic demonstration

For an approved independent reviewer, retain the seven inputs and exact comparison
in a [private replay bundle](TRIAL_REVIEW_BUNDLE.md). One offline command can verify
the relocated bundle. It includes the entire labeled source, requires explicit
acknowledgement, and is not anonymized or suitable for a label-withheld evaluator.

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
