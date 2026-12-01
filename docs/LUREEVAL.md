# LureEval: private operational evaluation receipts

LureEval lets organizations report comparable detector outcomes without sharing
messages, people, tenant identifiers, cases, or row-level scores. LureScope
produces a receipt from locally adjudicated outcomes; LureBench verifies and pools
only compatible receipts.

This is an evidence interchange format, not federated learning and not a claim
that all sites observe the same population.

## Privacy-minimized statement

A v1 receipt is an in-toto Statement whose predicate contains:

- protocol, sampling, labeling, decision-policy, and confidence parameters;
- opaque commitments to the evaluated cohort and label snapshot;
- aggregate confusion counts and exact one-sided error bounds;
- aggregate routing/resilience outcomes and a Pilot Gate result;
- optional slices only when every reported cell meets the declared minimum size.

The semantic validator uses exact field allowlists, excluding fields for source
paths, message content, subjects, addresses, message IDs, case IDs, URLs,
attachment names, raw message hashes and per-message scores. This is not a
sensitive-content detector: do not put private data in allowed labels, identifiers
or interpretation text. A schema alone cannot express all cross-field rules;
`lurebench verify-receipt` applies shape/type checks and semantic recomputation
in Python. The published JSON Schemas support independent implementations.

### Population consistency (unreleased hardening)

For both individual and pooled evidence, labeled routed cases (`TP + FP`) cannot
exceed all routed cases, and labeled non-routed cases (`TN + FN`) cannot exceed
the remaining processed population. Unlabeled/uncertain cases may fall on either
side; they are not implicitly treated as negative outcomes. Routing and resilience
rates must be numeric or null as appropriate, never booleans equated to zero/one.

Every published slice must fit the processed population. `source_type` and
`risk_tier` are partitions, so their published counts cannot sum above that
population; suppressed cells mean the sums need not equal it. `evidence_code`
slices may overlap. A `pass` gate has no failed checks; `fail` and
`insufficient_evidence` must identify at least one failed check. These are
necessary consistency checks, not reconstruction of the private plan or evidence.

These changes reject previously tolerated inconsistent inputs without changing
valid producer-generated v1 formats. Error messages do not echo unexpected field
names; malformed enum containers and numeric overflow yield controlled rejection.

## Authenticate a receipt

Unsigned receipts are useful for local review. Cross-organization aggregation
should require a trusted P-256 key for every source. LureEval wraps the statement
in a DSSE envelope and signs the exact pre-authentication encoding.

```bash
lurebench verify-receipt site-a.dsse.json \
  --public-key site-a-public.pem \
  --require-signature
```

Pool compatible sources and authenticate the resulting aggregate:

```bash
lurebench aggregate-receipts \
  --receipt site-a.dsse.json \
  --receipt site-b.dsse.json \
  --source-key "$PWD/site-a.dsse.json=$PWD/site-a-public.pem" \
  --source-key "$PWD/site-b.dsse.json=$PWD/site-b-public.pem" \
  --require-source-signatures \
  --signing-key consortium-private.pem \
  --issuer "Regional fraud-defense pilot" \
  --out pooled.dsse.json
```

Aggregation fails if cohorts repeat or protocols, sampling plans, labeling rules,
confidence levels, slice suppression thresholds, controls, or decision boundaries
differ. Pooled rates and confidence bounds are recomputed from counts; source
percentages are never averaged.

## Test an independent implementation

The [LureEval conformance kit](CONFORMANCE.md) publishes digest-bound positive and
negative vectors so implementations in other languages can test strict JSON,
privacy allowlists, schema boundaries, and arithmetic recomputation:

```bash
lurebench conformance --out lureeval-conformance-report.json
```

This semantic profile does not test DSSE key identity or detector performance.
Those are separate trust and measurement questions.

## Trust model and non-guarantees

A valid signature authenticates a statement to a key; it does not prove the
issuer followed the protocol or labeled outcomes correctly. Cohort commitments
detect accidental reuse but are not public record identifiers. Small-cell
suppression reduces disclosure risk but is not a formal differential-privacy
guarantee. Establish key ownership out of band, protect private keys, document
the sampling frame, and audit a sample of source adjudications before using a
pooled result for procurement or policy.

The normative artifacts are:

- [`lureeval-receipt-v1.schema.json`](../spec/lureeval-receipt-v1.schema.json)
- [`lureeval-aggregate-v1.schema.json`](../spec/lureeval-aggregate-v1.schema.json)
- [`lureeval-dsse-v1.schema.json`](../spec/lureeval-dsse-v1.schema.json)
- [`lureeval-conformance-suite-v1.schema.json`](../spec/lureeval-conformance-suite-v1.schema.json)
- [`lureeval-conformance-report-v1.schema.json`](../spec/lureeval-conformance-report-v1.schema.json)
