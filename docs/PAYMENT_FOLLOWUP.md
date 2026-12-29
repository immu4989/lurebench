# Verify a review without receiving payment IDs

**Source checkout · offline.** Did the submitted review narrow uncertainty
about the change in missed fraud? A before/after total alone cannot show
whether a known label changed or a different record was selected. This
check uses counts and face values grouped by **transition**.

## Try the synthetic handoff

An adjacent LureScope checkout can generate the five-payment example.
Set `PAYMENT_PARENT` to a trusted `0700` directory outside both repositories
(no symlinks). From LureScope, use a new directory:

```sh
.venv/bin/python -m scripts.run_payment_demo --followup \
  --out "${PAYMENT_PARENT:?}/review-demo"
```

From LureBench use only the resulting `changes.json`. These pins apply
only to the demo bytes:

```sh
.venv/bin/python -m lurebench.cli payment-followup "${PAYMENT_PARENT:?}/review-demo/changes.json" \
  --expected-sha256 7c112175a6a5e8918deb9675d2f5c75bb0fa7f930593e2bc534b76239e2aada2 \
  --before-cells-sha256 e776d5e2e412f444b4eb50d1007a9c7e80fa6b355788a94418f69c6a00c32e3d \
  --after-cells-sha256 74c7c9030e5e3290a1504ec16f2dff0a717b93f3d2a37cb0f93d4618b8976fbe
```

Obtain the three lower-case SHA-256 digests separately from a trusted
source. The first covers the exact changes file (regular local file, no
symlinks, at most 64 KiB). The others cover the canonical [cell tables](PAYMENT_EXPOSURE.md)
from two separate comparisons. LureBench reconstructs both tables and
checks their pins. Compare the report with LureScope's after excluding
only its `changes_sha256`. Do not request a register or worklist.
Use private storage even for this grouped file. Unlike the private
register reader, LureBench does not enforce directory or file modes
or a single hard link. Check access separately before the handoff.

## What the transition table proves

Use strict UTF-8 JSON. The only top-level fields are
`schema: "lure-payment-changes-v1"`, integer `budget` (0–10000) and a
nonempty `changes` array. Each group has exactly these fields:

- `before` and `after`: objects with `baseline`, `candidate`, `label`,
  using the [same states as payment cells](PAYMENT_EXPOSURE.md).
- `selected`: boolean. Only selected records can change; only
  `unknown` decisions and `unresolved` labels can be filled.
- `payments` and `usd_cents`: positive integer count and total face
  value. Each payment is worth 1–100,000,000,000 cents. The whole table
  covers at most 10,000 payments.

Include every payment once. Combine equal before/after/selected groups;
order is immaterial. Rebuild each side by summing by its own triple.
Canonical cells sort by baseline, candidate and label, with sorted JSON
keys, compact separators and one trailing LF.

The number selected must equal the smaller of the budget and the number
of informative payments. For each group, let `w` be its original missed
count width per payment. Only positive widths are selectable. Rank by
`(w × cents, w)`, largest first. The smallest selected amount in a
group cannot exceed its integer mean rounded **down**. The largest
unselected amount cannot be below its mean rounded **up**. A balanced
integer split in every group attains all these limits simultaneously.
If even these best-case selected scores fall below an unselected score,
the reported selection is impossible. Exact ties can be assigned unseen
IDs in either order.

Passing means **some** allocation fits, not that the actual amounts or
IDs followed that order. Only the private check can verify those.

## Read the result

This synthetic review fills just one label: the fifth payment is benign.
Both decisions are still unknown. The row is **partial**, but it can no
longer affect the missed-fraud comparison.

| Candidate minus baseline | Before | After |
| --- | ---: | ---: |
| Missed payment count | −3 to 0 | −2 to −1 |
| Missed face value | +$464 to +$474 | +$468 to +$470 |

The `lure-payment-followup-v1` report counts all five payments in
`total`. Only the `selected` rows are partitioned into `completed`
(all fields known), `partial` (some new information, still incomplete)
and `unchanged` (no new information). Here those counts are 0, 1 and 0.

`planned_reduction` is the full width the **actual cents-first list**
could remove. This need not equal the [separate count optimum](PAYMENT_REVIEW.md).
`observed_reduction` is the width before minus the width after, not the
change in a midpoint or an endpoint. Here both reductions are two count
units and 800 cents. No money has been saved or recovered. An unchanged
row still counts against the submitted list, but its observed gain is zero.

Exit 0 means a valid comparison, even with no progress. On exit 2 stop
and check the files and pins privately. Results cannot establish that
the inputs were complete or truthful, that a human reviewed a payment,
or that an agency should change a policy. Use only synthetic data in this
demo. Keep inputs, outputs, pins and terminal logs private: even grouped
transitions can reveal an individual amount or label, especially across
repeated runs. Do not publish or expose a query service.
