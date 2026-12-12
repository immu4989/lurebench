# Conditional reference-rate sensitivity contract v1

Unreleased extension, not a change to the existing label-sensitivity v1 format,
nine-file review bundle or nine-probe capability gate. Finite case/trial results
only: no model calls, new labels, probabilities of labels, confidence intervals,
population inference, costs/savings, deployment decision or authentication.

## Inputs and math

Pure parent-owned API `lurebench.label_rates_math.compute_label_rates(cases)`
accepts EXACTLY the five-field case input of `compute_label_sensitivity`:
id, original_label, allowed_labels, baseline and candidate. Reuse that existing
calculator for input admission if useful, but preserve no mutation and no I/O.
Limits unchanged: 1–10,000 cases, 1–100 common trials, at most 50,000 slots per
system; integers not bool/float; five outcome counts; one shared reference per
case across both systems and every trial. Source-bound plans still require 2+ trials.

The four metrics, in fixed order:

| key | reference_label | outcome |
|---|---|---|
| false_positive_response | 0 | positive |
| false_negative_response | 1 | negative |
| benign_no_decision | 0 | no_decision |
| fraud_no_decision | 1 | no_decision |

Each rate difference is (candidate count - baseline count) divided by ALL
scheduled slots in the SAME nonempty reference class, including abstentions,
errors and pending slots in that denominator. `no_decision` at inspection is
abstained + error + pending, never a successful negative response. These are
not answered-only confusion-matrix rates and do not measure how many humans
would review a message. When all slots are scored the first two agree with
ordinary finite-cohort FPR/FNR differences.

For metric/class y, required cases have allowed_labels=[y], optional cases have
[0,1], excluded cases have [1-y]. A reference assignment picks an arbitrary
subset of optional cases to belong to y. The same subset is used by both systems.
Class presence: `always_present` if required>0, `sometimes_absent` if required=0
and optional>0, `always_absent` otherwise. Bounds condition on a nonempty class;
undefined assignments are NEVER encoded as zero.

Let d be the recorded candidate-minus-baseline outcome count for a case.
For positive/negative metrics, observed contribution is d; completion lower
contribution is d-baseline.pending, upper is d+candidate.pending.
For no_decision, observed d already includes pending; completion lower is
d-candidate.pending, upper is d+baseline.pending. Each pending slot may finish
positive, negative, abstained or error. Existing completed outcomes stay fixed.
All endpoints are separate marginal extrema, not simultaneously attainable.

For any one endpoint, sum required contributions. Sort optional contributions
ascending for a lower endpoint, descending for upper. For EACH possible selected
cardinality k=0..optional, consider the required sum plus the first k contributions,
divided by trials*(required+k); omit zero denominator. Choose the exact extremal
ratio using integer cross products (or Fraction), never floating-point comparisons.
Ties select the smallest denominator (fewest optional cases). Do not reduce the
fraction: retain the chosen count numerator and scheduled-slot denominator.
Proof obligation: for fixed k, that prefix optimizes the numerator; denominator
is fixed, positive and common to both systems. Exhaust k to obtain the global
extremum. This is O(n log n), not exponential enumeration or independent ratio bounds.

Stored-label `original` selects cases whose original_label==y, regardless of
allowed_labels. It can therefore be outside allowed bounds or undefined even
when allowed references guarantee the class. Original uses recorded outcomes,
including pending as no_decision; it does not complete trials.

## Exact analysis format

Top-level keys: schema=`lurebench-label-rates-analysis-v1`, records,
trials_per_record, total_observations_per_system,
denominator_policy=`all_scheduled_slots_in_nonempty_reference_class`, metrics.
The first three numeric fields match the admitted cohort.

`metrics` has exactly the four keys above. Each metric has exactly:
reference_label (0/1), outcome (table),
class_records={required:int,optional:int,excluded:int}, class_presence,
original, observed, completion. Class counts sum to all records.

A rate endpoint is exactly {numerator:int,denominator:int}; numerator is signed,
abs(numerator)<=denominator<=50000, denominator positive and a multiple of the
common trial count. Zero numerator still retains the selected denominator.
`original` is an endpoint or null when its class is empty.
`observed` and `completion` each contain exactly lower,upper,direction.
If class always_absent: lower=null, upper=null, direction=`undefined`.
Otherwise endpoints follow exact extrema above; direction is increased when
lower.numerator>0, decreased when upper.numerator<0, unchanged when both
numerators=0, unresolved otherwise. Directions apply only when the class exists;
`sometimes_absent` must remain visible and is not a universal claim.

Examples: required benign d=-1, optional d=-2,+2, trials=2 yields observed
false-positive difference [-3/4,1/4], not the unattainable -3/2 from independent
numerator/denominator extrema. One ambiguous case, baseline two negatives and
candidate two positives, gives FP=2/2 and FN=-2/2 WHEN each class exists, but
both classes cannot be present together. Include this marginal limitation.

## Parent-owned source orchestration and CLI

Module `lurebench.label_rates`:
compare_label_rates(dataset,baseline_plan,baseline_outcomes,candidate_plan,
candidate_outcomes,evidence)->report; write_label_rates(same six,output);
verify_label_rates(same six,report)->verification.
Reconstruct the existing exact source-bound reference report, never accept a
supplied old report as source truth. Extract its admitted five input fields per
case and compute rates. Preserve the complete old report nested in the new one.

Report exact keys: schema=`lurebench-label-rates-v1`, reference_report (exact old
label-sensitivity report), analysis (new analysis), limitations (fixed list below).
Producer whole-report cap16MiB; private create-only publication; read-only exact
byte replay; invalid input2, bounded readable mismatch1, success0. Successful
publication/inspection is not a performance pass. No exception message leakage.

Verification exact keys: schema=`lurebench-label-rates-verification-v1`,
matches_replay, sources (six source hashes from reference_report),
supplied_report_sha256, limitations.
CLI `compare-label-rates` six existing kebab-case source flags + --out;
`verify-label-rates` same + --report. Existing v1 commands unchanged.

Limitations exact order:
1. finite_reference_rate_sensitivity_not_confidence_or_population_inference
2. same_reference_class_and_denominator_for_both_systems
3. all_scheduled_slots_not_answered_only_confusion_matrix_rates
4. undefined_reference_classes_are_not_zero_rates
5. metric_reference_and_completion_extrema_are_marginal_not_joint
6. reviewer_agreement_and_supplied_outcomes_are_not_authenticated_truth
7. no_relabeling_threshold_selection_new_inference_or_deployment_decision
8. raw_reference_report_remains_private_not_anonymized

## Independent LureScope consumer

`lurescope.label_rates.validate_label_rates_report(raw:bytes)->inspection`.
Strict8MiB whole-document intake. Reuse existing independent consumer admission
for nested reference_report (serialize compactly) and its strict JSON/type helpers
where useful; never import producer code. Independently recompute all new rate
analysis from nested cases, reject any malformed or contradictory derived field.
No network, filesystem, model execution or input mutation in this function.
Return EXACT keys: schema=`lurescope-label-rates-inspection-v1`,
status=`reported_unverified`,source_verified=false,records,
analysis (validated recomputation),review_coverage (from nested reference report).
Parent CLI `inspect-label-rates <private-report>` returns0 valid,2 invalid.
Source replay is separate. No browser support is claimed.

## Ownership and verification

Parent: pure math, orchestration, both CLIs, packaging, installed checks, READMEs,
changelogs, integration. Existing unfinished local work must be preserved.
Worker A: independent numerical oracle in Bench tests/test_label_rates_oracle.py.
Worker B: Scope lurescope/label_rates.py only, independent implementation.
Worker C: Bench tests/test_label_rates.py only (source/replay/CLI/adversarial).
Worker D: Scope tests/test_label_rates.py only (literal independent fixtures).
Worker E: Bench docs/LABEL_RATES.md, scripts/run_label_rates_demo.py and
tests/test_label_rates_demo.py only. Explain exact ratio proof and limits; use
primary sources only, no endorsement claims. Demo synthetic private create-only.
Worker F: Bench spec/label-rates-v1.schema.json and
tests/test_label_rates_distribution.py only. Self-contained nested-schema copy
must equal the existing v1 schema; test exact packaging and structural-only limits.
No new runtime dependencies, paid calls, pushes, releases or external coordination.
