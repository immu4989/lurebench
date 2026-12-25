# Reference-label sensitivity

Unreleased source-branch workflow, frozen at [contract v1](LABEL_SENSITIVITY_CONTRACT.md).
Compare two existing
fraud-task trial grids while making uncertainty about their reference labels
explicit. Every case stays in the cohort, including disagreements, uncertain
judgments and unreviewed cases. Existing datasets and trial reports are unchanged.

The question is narrow: **how much can candidate-minus-baseline counts change
under the declared reference choices and possible completion of pending slots?**
The answer is finite-cohort sensitivity, not confidence intervals, statistical
significance, population inference, fairness assessment, certification or a
deployment decision. No model is run, no case is automatically adjudicated, and
no winner or replacement truth label is selected.

For class-conditional error-rate differences, use the separate
[conditional reference-rate extension](LABEL_RATES.md). It optimizes the count
and its class denominator together, retains undefined classes and reports
no-decisions alongside false-positive/false-negative responses. Do not divide
this report's independent count extrema to infer those rate bounds.

## Try the synthetic example

From the unreleased LureBench checkout, in its installed development environment:

```sh
python scripts/run_label_sensitivity_demo.py --out private-label-demo
```

Choose a new output directory. Five synthetic cases and fixed scores show stored-label
accuracy increasing from 80% to 100%, while one disputed reference can reverse
the candidate-minus-baseline correct-count difference from +2 to -2. All five
cases stay included. This is a constructed example, not model performance.
The private output retains every replay input, the original unreviewed/pending
templates, both reports and a verification result; no provider is contacted.

In the matching unreleased LureScope environment, inspect the report separately:

```sh
lurescope inspect-label-sensitivity private-label-demo/label-sensitivity.json
```

Expect a correct-count interval of `[-2, 2]`, direction `unresolved`, and status
`reported_unverified`. The inspector checks arithmetic, not the source files.
LureScope's unreleased 13-check producer profile includes synthetic sensitivity
and private replay probes. To verify your own report, use the
[eight-file label review bundle](LABEL_REVIEW_BUNDLE.md); the nine-file
operational-group bundle covers a different format.

## Research motivation, not an inferential implementation

Wein, Homan, Aroyo and Welty's 2023 paper,
[Follow the leader(board) with confidence: Estimating p-values from a single test set with item and response variance](https://aclanthology.org/2023.findings-acl.196/),
examines comparisons with variation in items and human or model responses. Its
framework uses a null hypothesis about system metric distributions, a simulator,
and sampling strategies to study p-value estimation. That work motivates keeping
review disagreement visible rather than silently collapsing it into one label.

This workflow does **not** implement the paper's inferential method. It does not
sample items or responses, estimate distributions, perform hypothesis tests, or
produce p-values. It calculates extrema over explicitly permitted binary
references and pending outcomes on the supplied finite cohort. The two-reviewer
policy and these bounds are engineering choices, not statistical guarantees
derived from the paper.

The [NIST AI RMF Playbook's MEASURE guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
provides documentation motivation: MEASURE 1.1 calls for documenting what is not
measured, MEASURE 2.1 addresses evaluation data, metrics and tools, and MEASURE 2.5
addresses limits on generalization. Source hashes, review coverage and explicit
limitations make this particular calculation inspectable; they do not establish
that those broader outcomes have been met. Neither NIST nor the paper's authors
are represented as endorsing this project. These citations are not evidence of
adoption, compliance, certification or deployment suitability.

## Before starting

Use a source checkout or environment containing these unreleased commands. The
examples assume the `lurebench` command resolves to that environment; from its
checkout, `python -m lurebench.cli` is an alternative command prefix.

Have these six private source files available:

1. A valid Lure dataset, such as `private-heldout.jsonl`.
2. The baseline trial plan and its complete outcomes document.
3. The candidate trial plan and its complete outcomes document.
4. A two-reviewer evidence document, prepared below.

The existing [repeated-trial workflow](REPEATED_TRIALS.md) describes preparation
and outcome recording. Both plans must bind the same exact dataset bytes and
declare the same fraud task, threshold and trial count. Outcomes must bind their
own exact plan bytes, cover every scheduled case/trial coordinate exactly once,
and carry the correct case text hashes. A complete grid may contain explicit
`pending` rows: completed execution is not required, but missing rows are invalid.
Different detector names or contexts do not prove matched execution conditions.

Scores are interpreted at the declared threshold: `score >= threshold` is
positive (fraud), and a smaller score is negative (benign). This workflow does not
choose a threshold or calibrate scores. It retains abstentions, errors and pending
work separately instead of dropping them or treating them as negative scores.
Provenance-task comparisons are not supported.

Use a trusted local directory, keep the sources unchanged during calculation,
and choose a new output filename for each publication. The destination's parent
directory must already exist. Do not use public directories or shared terminal
logging: the comparison command prints the full private report as well as
saving it.

## Prepare and complete the evidence

For separate review, use [private assignments](LABEL_ASSIGNMENTS.md) to
collect the two responses and merge them into the evidence format below.
The single template in this section is for coordinator use. Do not send it
to both reviewers if they should remain unaware of one another's answers.

```sh
lurebench prepare-label-evidence \
  --dataset private-heldout.jsonl \
  --reviewer reviewer-a --reviewer reviewer-b \
  --rubric approved-rubric-v1 \
  --out private-label-evidence.json
```

Supply `--reviewer` exactly twice, with distinct names in a fixed order. Names
and the rubric identifier must be nonblank strings of at most 256 characters,
without control characters or Unicode surrogates. They are supplied declarations,
not authenticated identities, evidence of reviewer independence, or authenticated
rubric content. Retain the actual review instructions separately under your
approved private process.

Preparation writes canonical JSON to a new private file and returns a wholly
unreviewed document. It does not derive judgments from the stored truth labels.
The following illustrates the shape; angle-bracket digests are placeholders,
not a file to submit:

```json
{
  "schema": "lurebench-label-evidence-v1",
  "task": "fraud",
  "policy": "two-reviewer-agreement-v1",
  "dataset_sha256": "<64 lowercase hexadecimal characters>",
  "reviewers": ["reviewer-a", "reviewer-b"],
  "rubric": "approved-rubric-v1",
  "records": [
    {
      "id": "case-1",
      "text_sha256": "<64 lowercase hexadecimal characters>",
      "judgments": ["unreviewed", "unreviewed"]
    }
  ]
}
```

Using the approved rubric and private source material, enter each reviewer's
judgment in their corresponding position. Supported states, in fixed enumeration
order, are `benign`, `fraud`, `uncertain`, `unreviewed`. Edit only the judgments;
preserve the dataset binding, IDs, text bindings and declared reviewer order.
Keep the completed evidence private and stop editing it before comparison.

Rows may be reordered, but must cover the entire dataset exactly once. Dataset
hashes bind the exact source bytes; a text hash is SHA-256 of the case text encoded
as UTF-8. Changing even the dataset's formatting changes its dataset hash.
Evidence with missing, duplicate or unknown IDs, mismatched hashes, unsupported
states, unknown fields, duplicate JSON keys, invalid UTF-8 or an unsupported
schema/task/policy is rejected. Do not delete difficult cases to make evidence
acceptable.

### How judgments constrain references

| Judgment pair | Allowed reference labels |
| --- | --- |
| `benign`, `benign` | `[0]` |
| `fraud`, `fraud` | `[1]` |
| Any other pair | `[0, 1]` |

Agreement is a working assumption, not proof of truth. Disagreement does not
become a majority vote, a probability of fraud, or an inferred label. There is
exactly one reference choice per case, shared by both systems and every trial
of that case. Choices can differ across cases; no statistical independence or
common label for cases with shared text or lineage is inferred.

`review_coverage` has exactly `records`, `agreed_benign`, `agreed_fraud`,
`disagreed`, `uncertain`, `unreviewed`, and `pairs`. The five category counts
partition the cohort, using this precedence:

1. Any `unreviewed` judgment makes the category `unreviewed`.
2. Otherwise, any `uncertain` judgment makes it `uncertain`.
3. Otherwise, differing binary judgments make it `disagreed`.
4. Otherwise, the category is `agreed_benign` or `agreed_fraud`.

For example, `uncertain/unreviewed` counts as `unreviewed`, not both categories.
The `pairs` object retains all 16 ordered `first/second` state combinations,
including zero counts. `benign/fraud` and `fraud/benign` are different keys;
reviewer names are never keys. The complete matrix preserves detail that the
precedence categories alone would hide.

## Compare and replay

```sh
lurebench compare-label-sensitivity \
  --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json \
  --baseline-outcomes baseline/outcomes.json \
  --candidate-plan candidate/plan.json \
  --candidate-outcomes candidate/outcomes.json \
  --evidence private-label-evidence.json \
  --out private-label-sensitivity.json
```

Comparison reconstructs and validates the original trial grids, then counts
positive and negative predictions from their scores. It does not rely on a
previous report's correct/wrong totals when considering different references.
The stored dataset labels are retained for the `original` comparison.

Replay uses the same six source files and the published report:

```sh
lurebench verify-label-sensitivity \
  --dataset private-heldout.jsonl \
  --baseline-plan baseline/plan.json \
  --baseline-outcomes baseline/outcomes.json \
  --candidate-plan candidate/plan.json \
  --candidate-outcomes candidate/outcomes.json \
  --evidence private-label-evidence.json \
  --report private-label-sensitivity.json
```

Verification is read-only. Its result uses schema
`lurebench-label-sensitivity-verification-v1`, includes the reconstructed source
hashes, and reports `matches_replay`. Matching means the report bytes exactly
equal the canonical reconstruction, including its final newline. Reformatting
otherwise equivalent JSON causes a mismatch. Preserve the published file; the
pretty-printed comparison output on stdout is not a replacement for it.

| Command result | Exit code | Meaning |
| --- | --- | --- |
| Successful preparation or comparison | `0` | Valid publication, not a performance pass |
| Verification with `matches_replay: true` | `0` | Exact source replay matches |
| Verification with `matches_replay: false` | `1` | Readable, bounded report differs from replay |
| Invalid sources, arguments, unsafe output, or failed bounded intake | `2` | Operation rejected |

A readable bounded report need not parse as JSON to be a replay mismatch; the
comparison is byte-for-byte. Oversized or unreadable reports instead fail intake.
An unresolved result, wholly unreviewed evidence, pending work, or many wrong
responses does not by itself make comparison exit nonzero. Operational error
messages report an exception type, not its message or source paths.

## Read the counts and bounds

All differences are **candidate minus baseline**, in observation counts, not
rates or percentages. `correct` and `wrong` refer to the reference being used,
not independently established truth. `error` is an execution outcome and is
distinct from a scored but wrong prediction.

For case `i` and system `s`, let `P_s` and `N_s` be its recorded positive and
negative counts, and `Q_s` its pending count. For a reference `y`:

```text
correct_s(1) = P_s                 correct_s(0) = N_s
wrong_s(1)   = N_s                 wrong_s(0)   = P_s
d_i,m(y)    = m_candidate(y) - m_baseline(y)
```

Recorded abstentions, errors and pending slots contribute neither correct nor
wrong responses. They still count toward the fixed number of scheduled slots.
For either metric `m`, the three reported comparisons are:

```text
original_i,m         = d_i,m(original_label_i)
observed_i,m.lower   = min over y in allowed_labels_i of d_i,m(y)
observed_i,m.upper   = max over y in allowed_labels_i of d_i,m(y)
completion_i,m.lower = min over y in allowed_labels_i of (d_i,m(y) - Q_baseline)
completion_i,m.upper = max over y in allowed_labels_i of (d_i,m(y) + Q_candidate)
```

`original` uses the stored label even when it is outside the allowed set, so it
need not lie within `observed`. `observed` varies only the allowed reference.
`completion` additionally lets each pending slot become correct, wrong, an
abstention or an error. Existing abstentions and errors remain recorded outcomes;
they are not silently retried. With no pending slots, completion equals observed.
There is no cross-system pairing of pending outcomes or shared-randomness model.

Aggregate original differences are sums of per-case differences. Aggregate
interval endpoints are sums of the corresponding per-case endpoints. This is
possible because reference choices are unconstrained across cases, not because
the cases or trials are assumed statistically independent.

Each interval has exactly `lower`, `upper`, and `direction`:

| Condition | `direction` |
| --- | --- |
| `lower > 0` | `increased` |
| `upper < 0` | `decreased` |
| `lower == upper == 0` | `unchanged` |
| Otherwise, including a nonzero interval touching zero | `unresolved` |

These are directions of counts, not quality labels: increased wrong responses
means more wrong responses. A zero count difference does not imply identical
trial behavior or equal operational impact. Correct and wrong intervals are
separate **marginal** bounds; their extremes need not be attainable together.
An interval is an envelope, not a probability distribution or a promise that
every integer between its endpoints is attainable.

### Small examples

Each row below has one ambiguous case, `allowed_labels: [0, 1]`, two scheduled
trials per system, and stored `original_label: 1`. These are constructed counts,
not measured model performance.

| Baseline | Candidate | Original correct difference | Observed correct | Completion correct |
| --- | --- | --- | --- | --- |
| Two negatives | Two positives | `2` | `[-2, 2]` | `[-2, 2]` |
| Two positives | Two positives | `0` | `[0, 0]` | `[0, 0]` |
| One positive, one negative | One positive, one negative | `0` | `[0, 0]` | `[0, 0]` |
| One negative, one pending | One positive, one pending | `1` | `[-1, 1]` | `[-2, 2]` |

In the first row, reference `1` gives differences `(correct=2, wrong=-2)`;
reference `0` gives `(-2, 2)`. Both marginal intervals are `[-2, 2]`, but `(2, 2)`
is impossible, as is a correct difference of `0` for that single case. In the
second row, even disputed labels cannot change the zero difference between
identical completed outputs. In the third row, trial order can differ while
the counts remain equal. Comparing per-system label extrema separately would
lose the shared-reference constraint and produce incorrect bounds.

## Report and Python API

The report has exactly these top-level keys:

- `schema`: `lurebench-label-sensitivity-v1`.
- `task`: `fraud`.
- `reference_policy`: `two-reviewer-agreement-v1`.
- `sources`: six SHA-256 bindings, listed below.
- `review_coverage`: the category counts and complete ordered-pair matrix.
- `analysis`: per-case and aggregate calculations.
- `limitations`: the fixed ordered declarations listed below.

`sources` has exactly `dataset_sha256`, `baseline_plan_sha256`,
`baseline_outcomes_sha256`, `candidate_plan_sha256`,
`candidate_outcomes_sha256`, and `evidence_sha256`, each a 64-character lowercase
hexadecimal digest of the supplied file bytes.

`analysis` has exactly `schema`, `records`, `trials_per_record`,
`total_observations_per_system`, `outcomes`, `original`, `observed`, `completion`,
and `cases`. Its schema is `lurebench-label-sensitivity-analysis-v1`.
`total_observations_per_system` equals records times trials per record, including
pending and nonresponse slots. `outcomes` holds the summed five counts for each
of `baseline` and `candidate`.

Each case preserves `id`, `original_label`, `allowed_labels`, `baseline` and
`candidate`, and adds `original`, `observed` and `completion`. Each of those
three comparisons contains `correct` and `wrong`: integers for `original`,
bound objects for the other two. No rates, p-values, winner or inferred labels
are included.

The path-based APIs are:

```python
from lurebench.label_evidence import prepare_label_evidence, load_label_evidence
from lurebench.label_sensitivity import (
    compare_label_sensitivity,
    write_label_sensitivity,
    verify_label_sensitivity,
)

# Signatures; pass pathlib.Path objects for the files.
# prepare_label_evidence(dataset, output, *, reviewers, rubric) -> dict
# load_label_evidence(dataset, evidence) -> dict
# compare_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
#                           candidate_plan, candidate_outcomes, evidence) -> dict
# write_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
#                         candidate_plan, candidate_outcomes, evidence, output) -> dict
# verify_label_sensitivity(dataset, baseline_plan, baseline_outcomes,
#                          candidate_plan, candidate_outcomes, evidence, report) -> dict
```

Preparation returns the evidence document. Loading returns exactly `document`,
`allowed_labels` (an ID-to-list mapping), and `review_coverage`. Comparison returns
the report without publishing a report file; writing publishes it create-only
and returns it. Verification returns the replay result. None runs a model.

For already admitted in-memory counts, the pure calculator performs no filesystem
or network access, preserves case order, copies admitted mutable fields, and
does not mutate its input:

```python
from lurebench.label_sensitivity_math import compute_label_sensitivity

analysis = compute_label_sensitivity([
    {
        "id": "case-1",
        "original_label": 1,
        "allowed_labels": [0, 1],
        "baseline": {
            "positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0
        },
        "candidate": {
            "positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0
        },
    }
])
assert analysis["original"] == {"correct": 2, "wrong": -2}
assert analysis["observed"]["correct"] == {
    "lower": -2, "upper": 2, "direction": "unresolved"
}
```

Each input case must have exactly those five fields, with all five nonnegative
counts supplied for both systems. Both systems must have equal, positive total
trial counts for each case, with the same total across cases. Labels and counts
must be actual integers, not booleans or floats. Allowed references must be
exactly `[0]`, `[1]`, or `[0, 1]`; stored labels must be `0` or `1`. IDs must be
distinct nonblank strings of at most 256 characters without controls or Unicode
surrogates. Invalid shapes, values or work limits raise `ValueError`. This pure
calculation does not establish dataset membership or the validity of reviews.

## Independent report-only inspection

The matching unreleased LureScope source branch provides:

```sh
lurescope inspect-label-sensitivity private-label-sensitivity.json
```

Its Python entry point is
`lurescope.label_sensitivity.validate_label_sensitivity_report(raw: bytes) -> dict`.
It independently recomputes each case and aggregate bound without importing
producer math or requiring a newer producer. It checks strict JSON, supported
versions, exact fields, integer types, arithmetic, all 16 review-pair counts,
category precedence and agreement/ambiguity totals against the analysis cases.
Duplicate JSON keys, malformed UTF-8, nonfinite numbers, floats, booleans in
integer fields, and missing or unknown fields are rejected.

The inspection result has exactly `schema`, `status`, `source_verified`,
`records`, `original`, `observed`, `completion`, and `review_coverage`. The schema
is `lurescope-label-sensitivity-inspection-v1`; successful inspection always says
`status: "reported_unverified"` and `source_verified: false`. The CLI exits `0`
for an internally consistent report and `2` for rejected input. The Python
validator raises `ValueError` on rejection.

This check cannot establish actual dataset membership, bind the reported hashes
to source files, or authenticate the reviews or executions. Source-based replay
is a separate operation. The matching unreleased LureScope source now also
provides a private **Evidence JSON** browser view of these counts and complete
review-pair coverage. It independently checks the supplied arithmetic but remains
reported/unverified, with no source replay or automatic adjudication. Its 8 MiB,
125,000-value JSON budget can reject otherwise valid larger reports; use the CLI
for those. Neither interface adds this format to the existing nine-file review
bundle, and hosted availability is not implied by source changes. For an
approved reviewer who may see the original messages and labels, export a
[private label review bundle](LABEL_REVIEW_BUNDLE.md) with `--kind sensitivity`.

## Limits, privacy and interpretation

| Input or work item | Limit |
| --- | --- |
| Dataset | 64 MiB |
| Each evidence sidecar or outcomes file | 16 MiB |
| Each trial plan | 64 KiB |
| Producer sensitivity report | 16 MiB |
| LureScope report-only intake | 8 MiB |
| Cases | 1–10,000 |
| Trials per case in the pure calculator | 1–100 |
| Trials per case in the existing source-bound trial-plan workflow | 2–100 |
| Scheduled slots per system | At most 50,000 |

MiB and KiB use powers of 1024. The work limits apply together, not independently:
10,000 cases with 100 trials exceeds the slot cap. A producer-valid report larger
than 8 MiB cannot be admitted by the independent consumer. Do not drop cases to
fit a limit and present the result as the original complete cohort.

Intake requires bounded regular local files, rejects symlink inputs and checks
for ordinary source changes. Comparison captures source bytes in private
temporary files and rechecks the originals; this is not an atomic capture of
all files or a hostile-filesystem defense. Inputs and their parent directories
must be trusted and quiescent. The source-binding checks do not authenticate who
ran a system, whether supplied scores came from it, or how reviews were obtained.

Evidence and reports are canonical JSON published create-only as private files
(mode `0600` on POSIX). Existing destination entries are not replaced. Publication
requires local hard-link support and trusted parents; it is not a multi-file
transaction or a guarantee against every crash. Replay does not write reports.

Keep the dataset, outcomes, evidence, report and console output private. Evidence
contains raw IDs, declared reviewer names, the rubric identifier, judgments and
hashes. Reports retain raw IDs, original labels, allowed references, per-case
counts, review coverage and source hashes. Omitting message bodies does not
anonymize these artifacts: hashes and small counts can enable linkage. Private
file permissions are not encryption, suppression, redaction or permission to
publish. Protect copies and logs under the same disclosure rules as the inputs.

The report's `limitations` array is fixed in this exact order:

```json
[
  "finite_reference_sensitivity_not_confidence_intervals_or_population_inference",
  "reviewer_agreement_is_a_working_assumption_not_authenticated_truth",
  "one_reference_per_case_shared_across_systems_and_trials",
  "pending_completion_bounds_are_marginal_not_joint_or_paired_randomness",
  "raw_identifiers_counts_and_hashes_are_private_not_anonymized",
  "source_replay_is_not_execution_authentication_or_deployment_approval",
  "no_relabeling_calibration_threshold_selection_or_new_model_calls",
  "trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety"
]
```

This audit does not relabel the corpus, authenticate reviewer agreement, estimate
the probability that a reference is correct, infer shared-lineage labels, select
a threshold, calibrate scores, join Shadow logs automatically, or change the
nine-file review bundle. A bound that excludes zero supports only the stated
count direction under these working assumptions for this finite cohort. It does
not establish fairness, statistical confidence, certification, adoption or
deployment approval.
