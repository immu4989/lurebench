# Check what one review can resolve without seeing payment IDs

**Unreleased · source checkout · synthetic data.** Suppose two payments
total $10. Their labels are unresolved, and the baseline referred each
but the candidate did not. Reviewing the larger one can remove **$5 to
$9.99 of uncertainty** from the change in missed face value. The group
total cannot tell you which payment is larger, or by how much.

## Reproduce the bounds

Save this [payment cell table](PAYMENT_EXPOSURE.md) as `cells.json`:

```json
{
  "schema": "lure-payment-cells-v1",
  "cells": [
    {"baseline":"referred","candidate":"not_referred","label":"unresolved","payments":2,"usd_cents":1000}
  ]
}
```

```sh
.venv/bin/python -m lurebench.cli payment-exposure cells.json --review-budget 1
```

Read `review`, with `basis: "cells"`. Both payments are informative.
The count width starts at 2; one complete review removes 1. The value
width starts at 1,000 cents. A 500/500 split allows a best reduction
of 500. A 999/1 split allows 999. So the **remaining** width is 1–500
cents. This bounds an informed reviewer's *best* choice, not an arbitrary
selection made without individual values. Only endpoints are guaranteed.

For a LureScope handoff, supply the exact `--expected-sha256` of the
cells through a separate trusted channel. Compare the same budgets.
`informative`, `selected`, initial widths and count results must agree;
each private value result must lie inside the corresponding grouped
interval. Do not ask for the worklist. Passing this check cannot prove
which records were chosen or whether they were actually resolved.

## Why the limits are sharp

For any number of reviews assigned to one cell, select its largest
amounts. Every row has the same count width within that cell. Transferring
one cent from a larger to a smaller payment when they differ by at least
two cannot increase **any** top-r sum. Repeating gives the most balanced
integer split. In the other direction, concentrate cents until all but
at most one amount are either 1 or 100,000,000,000. This maximizes every
top-r sum. Each extreme works for every possible allocation of slots
between cells, so it still works after choosing the best allocation.
Sort by width times amount, not by amount alone. A width-two row uses
one slot. This calculation needs at most three groups of prices per cell.

## What one review buys

The target is the width (high minus low) of the **change in missed fraud**,
candidate minus baseline on the same payments. A review costs one slot.
It must learn **all** unknown decisions and the shared label on one row,
without changing any known facts. It fixes that row's contribution but
does not tell us in advance *where* the narrower interval will land.

For a single payment, a completed change is the fraud indicator times
(baseline referral minus candidate referral). The difference between its
largest and smallest possibilities is `w`, either 0, 1 or 2. The value
width is `w × usd_cents`. Both widths add across independent rows. Only
rows with `w > 0` are `informative` for this question. For example, an
unresolved payment with two known, identical decisions contributes zero.

The `review` object (`lure-payment-review-v1`) reports `initial_width`,
`best_reduction` and `remaining_width`. The last two contain separate
`low` and `high` bounds for each objective. `selected` is the smaller
of the budget and the number of informative rows. Use `--review-budget K`
once with an integer 0–10000, no sign or leading zeros. Omit it to keep the
original report. `--missed-change` is a separate question; it does not
condition the review calculation.

**Two objectives, not one promise.** With one slot, a $2 row with both
decisions unknown and a fraud label removes two count units and $4 of
width. A $10 row with opposing known decisions and an unresolved label
removes one count unit and $10 of width. The count optimum chooses the
first and the value optimum chooses the second. Never add the two optima
or assume one selection attains both.

## After review

[Check what the review actually resolved](PAYMENT_FOLLOWUP.md), including
partial responses, unchanged selections and the remaining uncertainty.

## Interpretation and safeguards

This is an offline exercise on a fixed synthetic register. It is not
a representative sample, a fraud probability, a payment hold, an estimate
of improper payments or a measure of money saved. If reviews have unequal
costs, information remains missing, or one finding constrains another
row, the promised reductions need not hold. Recompute from the updated
evidence and inspect what changed.

The [GAO fraud risk framework](https://www.gao.gov/products/gao-15-593sp)
emphasizes monitoring and feedback; GAO also
[distinguishes improper payments from fraud](https://www.gao.gov/products/gao-24-106608).
This calculation is a project method, not an agency standard or approval.
Keep all outputs and pins private. Small groups and differences across
budgets can expose individual values. Do not publish a query service.
