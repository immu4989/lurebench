# Leakage-audit correctness (unreleased)

Cross-split overlap can inflate evaluation results. The motivation is well
established: [Lee et al., ACL 2022](https://aclanthology.org/2022.acl-long.577/)
study training-data duplication and train/test overlap. This implementation is
a small dependency-free lexical and declared-family check, not that paper's
large-scale deduplication system or a test for undisclosed model training data.

```sh
lurebench audit-splits --split train=train.jsonl --split test=test.jsonl \
  --threshold 0.8 --shingle-size 5 --fail-on-leakage
```

The audit compares casefolded word-shingle sets using Jaccard similarity.
`--threshold` accepts finite numbers in [0, 1]; `--shingle-size` must be an
integer from 1 through 20. Short texts use their complete token sequence as
one shingle. Punctuation-only and empty text produce empty sets; by the metric's
existing convention, two empty sets have similarity one. They are therefore
reported conservatively, not silently missed by the inverted index.

At threshold zero **every cross-split pair qualifies**, including disjoint
texts. Even positive thresholds can produce quadratic work/output when most
records share shingles. The source-branch implementation now stops at explicit
work/output limits; it does not silently sample or truncate those pairs.

## Bounded, all-or-error analysis

The limits below apply across the **whole audit**, not separately to each split
pair. Within the limits, findings and similarity values retain the existing
algorithm's semantics. Exceeding a limit raises `AuditLimitExceeded` in Python
and exits 1 in the CLI, with no report or partial `passed` value. A resource stop
means **not evaluated**, not clean data and not evidence that leakage exists.

| Resource | Source-branch limit |
|---|---:|
| Named splits | 2–16, names up to 128 characters without controls/surrogates |
| Total records / message-text characters | 50,000 / 8 Mi characters |
| Retained per-record unique shingles / their total characters | 500,000 / 32 Mi characters |
| Candidate/index-posting visits | 5,000,000 |
| Jaccard comparisons / cumulative input-set sizes | 250,000 / 20,000,000 items |
| Combined family-boundary and near-duplicate findings | 20,000 |
| CLI source bytes | 8 MiB per file, 32 MiB combined; empty files reserve one byte |
| CLI JSONL record bytes | 1 MiB including its line ending |

Repeated terms in different records count separately toward retained shingles.
Repeated index postings count even if they refer to an already-seen candidate.
Comparison count and cumulative set size are checked before calculating the next
similarity. Shared family findings count only once per component/boundary.
Rolling shingle generation avoids allocating a separate full word list; Jaccard
uses intersection size without materializing a union set.

The core-v2 **clustering stage** shares record/text, shingle, posting and
similarity-work limits. Its subsequent boundary audit also applies finding limits.
These limits do not retroactively bound all earlier corpus-source loading and
deduplication work. V1 split assignments and previously published files remain
unchanged. Large historical records that previously ran may now be refused by
the audit CLI; this is an explicit intake change, not permission to omit them.

For a larger corpus, use a separately reviewed scalable audit or a documented
complete partitioning method that checks **every cross-partition boundary**.
Auditing each shard independently can miss leakage; do not present that as an
equivalent substitute. Raising limits in a local fork changes the resource
contract. Counters are not an OS memory cap, timeout, or proof of independence.

`--out` now creates a new mode-0600 report and refuses existing files, directories,
or symlink entries. Without `--out`, stdout remains unchanged; shell redirection
can overwrite files and create permissive permissions. Reports include record
and family identifiers, so review them before sharing. Input paths retain
Hub-compatible symlink handling; use trusted directories. This is not an atomic
multi-file snapshot or publisher authentication. Missing/unavailable files return
a controlled error without echoing their paths.

## Declared lineage

The audit requires at least two named splits. Repeated CLI split names and
empty names/paths are rejected instead of overwriting an earlier input. A
family present in three splits reports all three affected boundaries. Family
components now connect **all** populated `family_id`, `scenario_id`, `parent_id`,
`seed_id`, and `rewrite_of` fields, including references to other record IDs.
Chains and cycles merge transitively; absent-parent references can still connect
siblings. Conflicting annotations conservatively merge components. Invalid
annotation types fail rather than being string-coerced. Repeated IDs across
splits are reported as leakage; conflicting annotations on the same ID fail.
This only covers declared relationships, not undisclosed ancestry. Component
labels are deterministic under input reordering, not additions to the corpus.

The core-v2 builder uses these same lineage components and also groups
empty-shingle records together. Before exact-text deduplication removes a record,
it merges text equivalence with original ancestry. Affected retained records
receive a derived `meta.family_id` so removing a parent or duplicate cannot erase
a cross-family connection. Original in-memory inputs are not mutated; derived
output metadata can differ from source annotations, whose source commitments
remain in the build manifest. V1's frozen split assignment is unchanged.
Previously built corpora are not silently regenerated or relabeled.

## Meaning of a pass

A pass means no overlap was found by these **specific lexical and family
rules** in the supplied splits. It does not prove independence, semantic
novelty, lack of paraphrase leakage, truthful provenance, or absence from a
frontier model's training data. Empty split sizes are reported explicitly;
a vacuous pass is not evidence of adequate evaluation coverage. Review raw
record identifiers before publishing reports because audit findings include IDs.

Regression tests compare the indexed algorithm with exhaustive all-pairs
Jaccard checks across zero/positive thresholds, multiple shingle sizes,
empty sets, punctuation, case variants, short messages, and Unicode text.
