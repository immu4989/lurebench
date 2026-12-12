# Label-sensitivity implementation contract v1

Unreleased design contract for coordinated implementation. Existing datasets,
trial reports, review bundles and public versions remain unchanged. This is a
finite-cohort sensitivity audit, not a probabilistic label model or a fairness,
calibration, significance, authentication or deployment guarantee.

## Scope and limits

Fraud task only. Exactly two declared reviewers. Every record remains in the
cohort, including disputed, uncertain and unreviewed cases. One chosen reference
label applies to both systems and every trial for a case. Reference choices may
vary across cases; no independence assumption or shared-lineage label is inferred.
No new model execution, automatic adjudication, corpus relabeling, threshold
selection, automatic Shadow-log joins or changes to the nine-file review bundle.

Use existing bounded regular-file intake and private create-only publication.
Dataset limit 64 MiB; each sidecar, outcomes or report 16 MiB; trial plans 64 KiB.
At most 10,000 cases, 100 trials per case and 50,000 slots per system. Pure-engine
integers must be actual integers, never booleans/floats. Case IDs are distinct
bounded nonblank strings (256 characters, no controls or surrogates).

## Evidence API and wire format

Module `lurebench.label_evidence` owns:

- `prepare_label_evidence(dataset, output, *, reviewers, rubric) -> dict`
- `load_label_evidence(dataset, evidence) -> dict`
- `MAX_EVIDENCE_BYTES = 16 * 1024 * 1024`

Both use paths. Preparation writes private create-only canonical JSON and returns
the document. Reviewers must be a list of two distinct bounded nonblank names;
rubric is a bounded nonblank supplied rubric identifier, not authenticated content.
Preparation never derives judgments from stored truth labels. Exact document:

```json
{
  "schema": "lurebench-label-evidence-v1",
  "task": "fraud",
  "policy": "two-reviewer-agreement-v1",
  "dataset_sha256": "<64 lowercase hex>",
  "reviewers": ["reviewer-a", "reviewer-b"],
  "rubric": "approved-rubric-v1",
  "records": [{"id": "case-1", "text_sha256": "<64 lowercase hex>",
               "judgments": ["unreviewed", "unreviewed"]}]
}
```

Judgment states, in fixed enumeration order: `benign`, `fraud`, `uncertain`,
`unreviewed`. Require exact dataset digest and complete unique ID/text-digest
coverage. Rows may be reordered. Reject extra fields, duplicate JSON keys, bad
UTF-8, unsupported states/tasks/policies and malformed or oversized evidence.
Both binary judgments agreeing imply working allowed labels `[0]` or `[1]`;
every other pair implies `[0, 1]`. Agreement is an assumption, not proof of truth.

Loader return: `{"document": <document>, "allowed_labels": {id: [labels]},
"review_coverage": <coverage>}`. Coverage has exact keys `records`,
`agreed_benign`, `agreed_fraud`, `disagreed`, `uncertain`, `unreviewed`, `pairs`.
The five categories partition all records: any unreviewed judgment takes
precedence, then any uncertain judgment, then binary disagreement, then agreement.
`pairs` always has all 16 `first/second` keys and integer counts, preserving the
complete two-reviewer state matrix, including zeros. Reviewer names are not keys.

## Pure calculation contract

Module `lurebench.label_sensitivity_math` owns
`compute_label_sensitivity(cases: list[dict]) -> dict` with no filesystem/network
access and no input mutation. Each input case has exactly:

```json
{"id": "case-1", "original_label": 1, "allowed_labels": [0, 1],
 "baseline": {"positive": 0, "negative": 2, "abstained": 0, "error": 0, "pending": 0},
 "candidate": {"positive": 2, "negative": 0, "abstained": 0, "error": 0, "pending": 0}}
```

All five nonnegative counts must be supplied, with equal positive trial totals
per system and a common trial total across cases. Allowed labels are exactly
`[0]`, `[1]` or `[0, 1]`, with actual integers. Stored original labels are actual
integers 0 or 1. Preserve case order and copies of the admitted case fields.

For reference y, correct counts are positive counts for y=1, negative for y=0;
wrong counts use the opposite category. For either metric, recorded difference
is candidate minus baseline. `original` evaluates recorded differences at the
stored dataset label. `observed` bounds differences over allowed labels.
`completion` also allows each pending slot to become correct, wrong, an abstention
or an error, with no cross-system pairing assumption. For each reference y:
lower = recorded difference minus baseline pending;
upper = recorded difference plus candidate pending.
Minimize/maximize across the SAME per-case reference y for both systems. Sum
per-case bounds for aggregate bounds. These are separate marginal intervals;
correct/wrong extremes need not be jointly attainable.

A bound is exactly `{"lower": int, "upper": int, "direction": str}`. Direction:
`increased` if lower > 0, `decreased` if upper < 0, `unchanged` if both zero,
otherwise `unresolved`. Each of `original`, `observed`, `completion` has keys
`correct` and `wrong`; original values are integers, the others are bound objects.

Output exact keys: `schema` (`lurebench-label-sensitivity-analysis-v1`), `records`,
`trials_per_record`, `total_observations_per_system`, `outcomes`, `original`,
`observed`, `completion`, `cases`. Outcomes has baseline/candidate with summed
five counts. Each output case has its five admitted input fields plus `original`,
`observed`, `completion`. No rates, p-values, selected winner or inferred labels.

Essential examples: identical completed outputs give [0,0] even if disputed;
one disputed case with two candidate positives and two baseline negatives gives
correct observed [-2,2]; one positive/one negative per system gives [0,0].

## Source-bound orchestration (parent-owned)

Module `lurebench.label_sensitivity` owns `compare_label_sensitivity(dataset,
baseline_plan, baseline_outcomes, candidate_plan, candidate_outcomes, evidence)`,
`write_label_sensitivity(<same six paths>, output)` and
`verify_label_sensitivity(<same six paths>, report)`.

Capture bounded source bytes, reconstruct existing same-case trial comparison to
admit exact complete grids/task/threshold, require fraud task, then derive positive
and negative counts from each supplied score using the declared threshold (>=).
Retain original labels, nonresponses and pending counts; use the evidence loader
for allowed references. Recheck sources for ordinary changes, no atomic-capture
claim. Reports are create-only private canonical JSON. Replay is read-only and
returns `matches_replay`; readable bounded mismatches exit 1, invalid inputs exit 2.

Report exact keys: `schema` (`lurebench-label-sensitivity-v1`), `task` (`fraud`),
`reference_policy` (`two-reviewer-agreement-v1`), `sources`, `review_coverage`,
`analysis` (pure calculation output), `limitations`. Sources has six exact keys:
`dataset_sha256`, `baseline_plan_sha256`, `baseline_outcomes_sha256`,
`candidate_plan_sha256`, `candidate_outcomes_sha256`, `evidence_sha256`.
Limitations, exactly in this order:

1. `finite_reference_sensitivity_not_confidence_intervals_or_population_inference`
2. `reviewer_agreement_is_a_working_assumption_not_authenticated_truth`
3. `one_reference_per_case_shared_across_systems_and_trials`
4. `pending_completion_bounds_are_marginal_not_joint_or_paired_randomness`
5. `raw_identifiers_counts_and_hashes_are_private_not_anonymized`
6. `source_replay_is_not_execution_authentication_or_deployment_approval`
7. `no_relabeling_calibration_threshold_selection_or_new_model_calls`
8. `trusted_quiescent_inputs_not_atomic_capture_or_hostile_filesystem_safety`

CLI (parent): `prepare-label-evidence --dataset --reviewer <repeat exactly twice>
--rubric --out`; `compare-label-sensitivity` with six source flags and `--out`;
`verify-label-sensitivity` with six source flags and `--report`. Source flags use
kebab case. Comparison/preparation exit 0 on valid publication, not a performance
pass. Verification exits 0 for exact replay. Never print exception messages/paths.

## Independent consumer (not a browser feature)

Module `lurescope.label_sensitivity` owns
`validate_label_sensitivity_report(raw: bytes) -> dict`. Admit strict bounded JSON
(8 MiB file cap, no duplicate keys, no nonfinite/boolean-as-integer values); reject
unsupported versions, unknown/missing fields and arithmetic/coverage contradictions.
Recompute every case and aggregate bound independently without importing producer
math or requiring a newer producer. Require exact 16-pair coverage reconciliation
and singleton/ambiguous reference counts matching the analysis cases.
Return exactly `{"schema": "lurescope-label-sensitivity-inspection-v1",
"status": "reported_unverified", "source_verified": false, "records": int,
"original": <original totals>, "observed": <observed totals>,
"completion": <completion totals>, "review_coverage": <coverage>}`.
This cannot establish actual membership, source binding or authentic reviews.
The parent may expose a private CLI inspector; no web UI or nine-file bundle
support is claimed in this milestone.

## Parallel ownership

1. Evidence implementation: `lurebench/label_evidence.py`, evidence JSON schema.
2. Pure calculation: `lurebench/label_sensitivity_math.py` only.
3. Independent numerical oracle: new `tests/test_label_sensitivity_oracle.py`.
4. Evidence adversarial tests: new `tests/test_label_evidence.py`.
5. Source/replay integration tests: new `tests/test_label_sensitivity.py`.
6. Consumer implementation: Scope `lurescope/label_sensitivity.py` only.
7. Consumer independent tests: Scope `tests/test_label_sensitivity.py` only.
8. Synthetic demo: `scripts/run_label_sensitivity_demo.py` and its own demo tests.
9. User guide: `docs/LABEL_SENSITIVITY.md` only.
10. Distribution contract: report JSON schema and new distribution tests.

Parent owns source orchestration, shared CLIs, packaging metadata, READMEs,
changelogs, capability decisions and integration. Do not edit another owner's
files or existing unfinished review-bundle/compatibility changes. No pushes,
releases, paid inference, external coordination or new runtime dependencies.
