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

The [Inspect bridge](INSPECT_BRIDGE.md) remains single-epoch only. LureScope's
browser does not yet natively validate trial reports. Retain this evidence beside
an approved pilot and use the CLI verifier, not a browser badge.
