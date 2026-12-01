# Cross-generator, unseen-lineage evaluation (unreleased)

Holding out a generator does not by itself hold out the underlying phishing
scenario. In a paired-rewrite corpus, training on generator A's rewrite of a seed
and testing generator B's rewrite of that same seed can reward memorized scenario
content. This source branch therefore defaults `cross-generator` to
`--split-mode lineage_disjoint`.

```sh
lurebench cross-generator -d data/full/paired/human.jsonl \
  -d data/full/paired/deepseek-v4-pro.jsonl -d data/full/paired/glm-4.6.jsonl \
  -d data/full/paired/mistral-large-latest.jsonl --split-mode lineage_disjoint
```

This trains the local TF-IDF detector. It makes no provider calls and generates
no new lures. The default policy is a source-branch change, not PyPI 0.11.0.

## Exact split rule

1. Require unique record IDs and generator names on every AI record. Construct
   connected components from record IDs and all declared `family_id`,
   `scenario_id`, `parent_id`, `seed_id`, and `rewrite_of` references. The
   [leakage audit](LEAKAGE_AUDIT.md) uses the same declared-lineage relationships.
2. Canonically label each component with its lexicographically first explicit
   annotation token, falling back to its first record ID. Hash UTF-8 bytes of
   `lurebench-logo-lineage-v1` + NUL + the label with SHA-256. Interpret the digest
   as a big-endian integer. A component is held out if the integer modulo `k`
   is zero (`--human-holdout-k`, default 5).
3. For each generator, train on human records plus other-generator AI records
   from non-held-out components. Evaluate human records and that generator's AI
   records only from held-out components. All other records are excluded from
   that fold, not moved across boundaries to fill an empty class.
4. Validate every fold has both classes in training and evaluation **before any
   training starts**. Sort fold records by ID for order-invariant input to the
   trainer. Invalid or missing scores fail; no missing value becomes benign.
5. Before any fold trains, reject any cross-partition normalized-text overlap.
   Profile `lower-whitespace-v1` applies Python Unicode lowercase, collapses
   whitespace runs to an ASCII space and strips surrounding whitespace. Exact
   resulting strings are compared, without hash-collision assumptions. This is
   not casefolding, Unicode normalization, paraphrase or homoglyph detection.
   No record is silently dropped, reassigned or deduplicated. Repair/review the
   corpus separately and document any changed experiment rather than retrying
   split parameters until an attractive result appears.

The report gives split mode, train/test sizes, component counts, and declared
component overlap, normalized-text profile and the count of distinct overlapping
normalized strings (not record pairs). Hash allocation is approximately 1/k, not an exact class
balance guarantee. Small or heavily connected corpora can fail. Do not search
different split controls until performance looks favorable. Add independently
collected data or preregister a changed design, then report that change.

Input admission is bounded to 50,000 records, 8,388,608 total source-text Unicode
characters, 64 generators and 1,000,000 record-by-generator fold considerations.
Text must be a nonempty string after normalization. Exceeding a limit refuses
the whole run before training; these are work bounds, not an OS memory or training
time guarantee. Within-partition duplicates are retained and may still distort
metrics. A zero overlap count does not establish independent observations.

This guard follows the separation of training and evaluation data discussed in
[scikit-learn's cross-validation guidance](https://scikit-learn.org/stable/modules/cross_validation.html).
It does not establish a validated agency evaluation design or remove unknown
pretraining exposure. Historical reports below predate this added text guard;
their retained numbers and files have not been replaced.

## Historical reproduction and limits

### Mutable detector integrations

All input records are validated and detached before callbacks. Each fold's
training and scoring callbacks receive separate copies, including nested
metadata. Targets and fold accounting are computed from the evaluator's retained
records, not callback-mutated objects; mutations or exceptions cannot ordinarily
rewrite the caller's records or poison later folds. Schema-external attributes
and subclass identity are not retained.

This follows the existing harness's ordinary object-isolation contract. It is
**not** an in-process security boundary, an atomic snapshot of concurrently
changing caller data or label withholding: the existing scoring adapter still
receives a complete Lure record. Run only trusted adapters, review their data
access, and use the separate label-withheld handoff for externally scored tests.
Independent review is still required before interpreting experimental metrics.

### Local paired-corpus check, 2026-09-29

The [aggregate study report](lineage-study-2026-09-29.json) pins the four input
shards, relevant source files, parsed records, and recorded library versions.
It contains no message text. On the same 1,072-record corpus, the historical
run reproduces AUC 0.583 / 0.574 / 0.835 and exposes 245 / 260 / 294 shared
lineage components across training and test. The stricter protocol reports:

| Held-out generator | Test AI | Test human | AUC | Balanced accuracy at 0.5 | Declared lineage overlap |
|---|---:|---:|---:|---:|---:|
| DeepSeek V4 Pro | 40 | 55 | 0.787 | 0.741 | 0 |
| GLM 4.6 | 41 | 55 | 0.776 | 0.671 | 0 |
| Mistral Large Latest | 55 | 55 | 0.926 | 0.836 | 0 |

These **different training and test samples** do not measure a paired model
improvement or show that removing leakage causes higher performance. The fixed
hash rule was implemented before this run; no split search was performed.
Small shared cohorts, source confounds, and missing uncertainty analysis limit
interpretation. The run made no paid/provider calls or new generations. Reproduce
both protocols locally from the repository root using the training extra:

```sh
python scripts/eval_lineage_provenance.py --out /tmp/new-lineage-study.json
```

The destination must not exist. Numerical results may vary across dependency
versions; compare the recorded environment and exact input/source hashes. The
hashes are local observations, not authenticated loaded-code attestations.

### Legacy mode

`--split-mode legacy_index` retains the previous every-kth-human test slice,
training on all other-generator AI and testing all held-out-generator AI. It
reports declared-family and normalized-text overlap but does not remove either.
It is only a historical
comparison, not the new default or evidence of unseen-family generalization.
Existing result tables and frozen corpus shards are not silently overwritten.

The stricter split handles **declared** ancestry and the specified normalized-text
equality only. It does not discover
unannotated paraphrases, pretraining contamination, common campaigns, or source
artifacts; use lexical audits and provenance review too. Components need not be
statistically independent, and folds reuse data. AUC has no selected decision
threshold; balanced accuracy, recall, and FPR do. Near-chance point estimates
do not establish equivalence or prove a detector cannot generalize. No population
confidence bounds or live deployment safety claims follow from these scores.
