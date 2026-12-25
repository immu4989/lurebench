# Conditional reference-rate sensitivity

Unreleased, source-branch-only extension governed by the frozen
[label-rates contract](LABEL_RATES_CONTRACT.md). This is separate from the existing
[label-sensitivity count report](LABEL_SENSITIVITY.md), its earlier demo, the
nine-file operational-group bundle and its commands. To hand off a rate report
and all six sources to an approved reviewer, use the separate
[private label bundle](LABEL_REVIEW_BUNDLE.md) with `--kind rates`. The paired
LureScope v4 profile exercises both report types and both review protocols.

The question is narrow: how far can a candidate-minus-baseline response-rate
difference move when allowed reference choices change both class membership and
its denominator? The calculation uses supplied finite case/trial counts. It does
not execute a model, obtain new judgments, relabel a dataset, select a threshold,
calibrate scores, estimate label probabilities, produce confidence intervals or
make a deployment decision. A successful publication, replay or inspection is
not a performance pass.

## Motivation, not statistical authority

[NIST AI RMF 1.0, section 3: AI Risks and Trustworthiness](https://airc.nist.gov/airmf-resources/airmf/3-sec-characteristics/)
describes interacting trustworthiness characteristics. Section 3.1 connects
accuracy measurements with documented test sets and methodology; section 3.4
discusses transparency and its limits. These motivate making the cohort,
denominator and unmeasured questions explicit. A rate calculation alone does not
establish validity, reliability, fairness, safety or trustworthiness.

The official [scikit-learn model-evaluation guide](https://scikit-learn.org/stable/modules/model_evaluation.html#multilabel-confusion-matrix)
defines false-positive rate as `FP / (FP + TN)` and false-negative rate as
`FN / (FN + TP)`. That motivates spelling out when our scheduled-slot quantities
agree with those familiar definitions and when they do not. This implementation
does not call scikit-learn and does not replace its metric APIs.

These primary sources provide motivation and terminology only. Neither source
supplies this subset-prefix algorithm or a statistical guarantee for its bounds.
The proof below is a finite combinatorial argument under the declared contract,
not a claim of sampling coverage, significance or generalization. Neither NIST
nor scikit-learn endorses this project; no adoption, compliance or certification
is claimed.

## Run the private synthetic example

From the matching LureBench source checkout in a Python 3.11+ environment:

```sh
python -m scripts.run_label_rates_demo --out private-label-rates-demo
```

Choose a new directory under an existing trusted parent. All messages, reviewers,
judgments, outcomes and scores are fixed synthetic fixtures, not measurements of
a model or observations of real people. No network service, inference engine or
provider is called. Scores `0.1` and `0.9` encode fixture negatives and positives
against a declared `0.5` threshold; they are not fitted or calibrated estimates.
The script has no dependency on the earlier label-sensitivity demo.

The main report uses four cases with two scheduled trials per system per case:

| Case | Stored label | Allowed references | Baseline slots | Candidate slots |
|---|---|---|---|---|
| required-benign | 0 | `[0]` | positive, negative | negative, negative |
| optional-minus | 1 | `[0,1]` | positive, positive | negative, negative |
| optional-plus | 0 | `[0,1]` | negative, negative | positive, positive |
| required-fraud | 1 | `[1]` | pending, error | abstained, pending |

The actual IDs have a `synthetic-` prefix. Matching benign/fraud judgments produce
the singleton choices. A disagreement produces the first ambiguous case; an
uncertain/unreviewed pair produces the second. Both remain included. Agreement
is only a working reference assumption, not authenticated truth.

For the benign false-positive response difference, the required contribution is
`-1`; the optional contributions are `-2` and `+2`. Every possible benign subset
is small enough to show explicitly:

| Optional cases selected as benign | Count difference | Scheduled benign slots | Difference |
|---|---|---|---|
| neither | -1 | 2 | `-1/2` |
| optional-minus | -3 | 4 | `-3/4` |
| optional-plus | +1 | 4 | `1/4` |
| both | -1 | 6 | `-1/6` |

The exact observed bounds are `[-3/4, 1/4]`, direction `unresolved`. Dividing the
smallest count difference (`-3`) by the smallest denominator (`2`) gives the
unattainable `-3/2`: selecting the case that supplies `-2` also adds two scheduled
slots. The same selected class and denominator must be used for both systems.
The stored-label difference is `1/4`; it is just one reference choice here.

The fraud no-decision difference is observed as `0/2` at both extrema. Its
completion bounds are `[-1/2, 1/2]`: one pending slot on each side can resolve
differently, but the already recorded error and abstention stay fixed. The
false-negative response interval widens from `[-2/4, 2/4]` to `[-3/4, 3/4]` under
completion. No pending slot is actually run or rewritten to obtain these bounds.

The directory retains 12 files: `messages.jsonl`, both `baseline/` and `candidate/`
plan/pending-outcomes pairs, `baseline-observed.json`, `candidate-observed.json`,
`evidence-template.json`, `evidence.json`, `label-rates.json`, `replay.json` and
`demo.json`. The pending and unreviewed templates stay untouched. `demo.json`
also contains explicit five-field inputs and results for two pure one-case
illustrations, separate from the six-source-bound main report.

## What the rates mean

All four metrics are **candidate minus baseline**. For a selected reference
class, divide the corresponding outcome-count difference by *all scheduled
slots in that same nonempty class*:

| Metric key | Reference class | Counted outcome |
|---|---|---|
| `false_positive_response` | benign, 0 | positive |
| `false_negative_response` | fraud, 1 | negative |
| `benign_no_decision` | benign, 0 | abstained + error + pending |
| `fraud_no_decision` | fraud, 1 | abstained + error + pending |

Abstentions, errors and pending slots are nonresponses, not successful negatives.
They stay in the denominator even when neither system has answered. These are
not answered-only confusion-matrix rates, accuracy scores or counts of messages
that a human would review. When every slot is scored, the first two become
ordinary finite-cohort FPR/FNR differences. With nonresponses, do not discard
those slots or silently treat them as negatives to recover a familiar metric.

A difference of `1/4` is `0.25` in rate units, or **25 percentage points**. It is
not a 25% relative increase. For example, moving from 50% to 75% is +25 percentage
points but a 50% relative increase; moving from 0% to 25% has the same rate
difference but no defined relative percent increase. This format stores only
exact count/slot fractions, not relative percent changes or rounded displays.

Interpret directions only for assignments where the class exists:

- `increased`: the lower numerator is strictly positive.
- `decreased`: the upper numerator is strictly negative.
- `unchanged`: both endpoint numerators are zero.
- `unresolved`: neither strict sign conclusion follows.
- `undefined`: no allowed assignment contains this class.

These are descriptive signs, not winner labels or recommendations. A reduction
in one response metric can coexist with more nonresponses or different behavior
on another class.

## Undefined classes and marginal bounds

For a reference class, `required` cases allow only that label; `optional` cases
allow both labels; `excluded` cases allow only the other label. Class presence is
`always_present` if there is a required case, `sometimes_absent` if only optional
cases can supply it, or `always_absent` otherwise. The three counts sum to the
cohort size. Bounds condition on a **nonempty** class. An empty class is never a
zero-rate observation: `always_absent` has null endpoints and direction
`undefined`. `sometimes_absent` remains visible alongside its conditional bounds.

In `demo.json`'s `one_ambiguous_case`, baseline has two negatives and candidate two
positives. If its reference is benign, the FP difference is `2/2`; if fraud, the
FN difference is `-2/2`. Both classes are `sometimes_absent`, and they can never
be present together in this one-case cohort. The two extrema are not a jointly
attainable performance claim. Its stored benign label also makes the original
fraud metric null. In `benign_only`, fraud is `always_absent` and remains undefined
even though the benign difference is `2/2`.

Every metric, endpoint, reference choice and pending completion is optimized
separately. Do not combine endpoints into a claimed joint confusion matrix or
single possible run. `original` selects stored dataset labels independently of
allowed references and uses recorded outcomes, including pending as no-decision.
Thus it may lie outside allowed bounds, or be null even when allowed references
guarantee the class. The tool does not overwrite the stored labels to resolve
this difference.

## Why the exact algorithm works

Fix one metric, one endpoint and a common trial count `T`. Let `r` be the number
of required cases and `m` the number of optional cases. For each case let `d` be
its recorded candidate-minus-baseline outcome count. Endpoint contributions are:

| Outcome | Observed | Completion lower | Completion upper |
|---|---|---|---|
| positive or negative | `d` | `d - baseline.pending` | `d + candidate.pending` |
| no-decision, already including pending | `d` | `d - candidate.pending` | `d + baseline.pending` |

Each pending slot may finish positive, negative, abstained or error. Existing
completed outcomes remain fixed. These contributions are attainable for the
chosen marginal outcome, without assuming shared randomness or inventing new
recorded results.

Sum the required contributions to obtain `A`. Sort optional contributions
ascending for a lower endpoint, descending for an upper endpoint. For every
`k = 0, ..., m`, evaluate the prefix ratio
`(A + sum(first k contributions)) / (T * (r + k))`, skipping a zero denominator.

For fixed `k`, the denominator is fixed, positive and shared by both systems.
Any selected contribution worse than an unselected one can be exchanged without
changing the denominator. Repeating that exchange gives the sorted prefix, which
therefore optimizes the numerator for that cardinality. Every allowed reference
assignment has one of the enumerated cardinalities; taking the exact best ratio
across all `k` gives the global endpoint. Sorting dominates: `O(n log n)` time,
not exponential enumeration and not independent numerator/denominator bounds.

Compare signed ratios by integer cross products (or exact fractions), never
floating-point order. Ties choose the smallest denominator, equivalently the
fewest optional cases. Store the winning numerator and scheduled-slot denominator
**unreduced**: `2/2`, `0/2` and `-2/4` retain their slot counts rather than becoming
`1/1`, `0/1` and `-1/2`. Endpoints have positive denominators that are multiples
of `T`. The pure API admits 1–10,000 cases, 1–100 common trials and at most 50,000
slots per system, using integer counts, not bools or floats. Source-bound trial
plans additionally require at least two trials.

## Exact sources, replay and separate inspection

The six source files, in order, are the dataset, baseline plan, baseline outcomes,
candidate plan, candidate outcomes and review evidence. Both plans must bind the
same exact dataset bytes and the same fraud task, threshold and trial count.
Each outcomes file must bind its own exact plan bytes and contain every
case/trial coordinate exactly once, with matching text hashes. Evidence must
bind the dataset/text bytes and cover every case. Explicit pending rows are
valid; omitted rows are not. See [reference-label sensitivity](LABEL_SENSITIVITY.md)
for evidence preparation and the two-reviewer policy.

The producer reconstructs the complete existing v1 reference report from these
sources, then nests it unchanged under `reference_report` in
`lurebench-label-rates-v1`. No supplied older report substitutes for source truth.
The six exact source SHA-256 hashes reside in that nested report; verification
returns them alongside the SHA-256 of the supplied rate-report bytes.

Using the matching source-branch command, replay the demo without changing it:

```sh
python -m lurebench.cli verify-label-rates \
  --dataset private-label-rates-demo/messages.jsonl \
  --baseline-plan private-label-rates-demo/baseline/plan.json \
  --baseline-outcomes private-label-rates-demo/baseline-observed.json \
  --candidate-plan private-label-rates-demo/candidate/plan.json \
  --candidate-outcomes private-label-rates-demo/candidate-observed.json \
  --evidence private-label-rates-demo/evidence.json \
  --report private-label-rates-demo/label-rates.json
```

For a separate new publication use `compare-label-rates` with the same six
source flags, replacing `--report` with `--out` and a new report filename.
The producer has a 16 MiB whole-report limit. Replay is an exact **byte** comparison
against fresh reconstruction: semantically identical JSON with different
whitespace is a mismatch. Verification does not rewrite the sources or supplied
report. CLI exit codes are 0 for matching replay/successful publication, 1 for a
bounded readable report mismatch, and 2 for invalid input. Error output does not
print exception details.

In the matching unreleased LureScope source environment, the separate command is:

```sh
lurescope inspect-label-rates private-label-rates-demo/label-rates.json
```

Its independent consumer admits at most 8 MiB, validates the nested report and
recomputes the rates without importing producer code. It returns
`status: reported_unverified` and `source_verified: false`; exit 0 means valid
inspection, not source replay. Invalid input exits 2. A producer-sized report can
therefore exceed the consumer's smaller intake limit.

The matching unreleased LureScope source also accepts `label-rates.json` in its
private **Evidence JSON** browser view. It recomputes internal arithmetic and
shows exact signed fractions, both count/rate assumptions, full review coverage,
and sometimes/always-absent classes without claiming a winner. The browser's
additional 125,000-value JSON budget can reject otherwise valid CLI-sized reports.
No report is uploaded, but counts and hashes remain potentially identifying.
This is source-only support, not a claim that the hosted lab has been updated.

## Privacy and operational limits

The demo requests private directories (`0700` on POSIX) and publishes private
files (`0600`), with create-only writes. Existing output files, directories and
symlinks are never replaced. A failure may leave partial private artifacts;
choose a different new destination rather than expecting an automatic overwrite
or rollback. Keep the existing parent trusted and inputs quiescent. These local
checks do not claim hostile-filesystem safety or a cross-file crash transaction.

The nested report contains raw case identifiers, counts and hashes. Removing
message text or retaining only hashes does not make it anonymous. The demo
prints its synthetic summary, and the producer commands print private report or
verification material; keep terminal captures and output directories private.
Do not substitute real private data into public examples.

Exact replay confirms consistency with retained bytes, not who generated them,
whether any detector actually executed, reviewer independence, label truth or
representativeness. These bounds do not estimate human-review workload, costs,
savings, population performance or deployment suitability. There are no financial
assumptions. The source-branch demo adds no runtime dependency, performs no paid
calls and makes no release or distribution-availability promise.
