# Could one fewer miss require one more legitimate referral?

**Yes, in this synthetic example.** The baseline refers neither payment.
The candidate refers both. Their labels are unresolved. The usual report
allows zero to two additional benign referrals. But if the candidate
misses **exactly one fewer** fraud payment, one payment must be fraud
and the other benign. The candidate then sends exactly one more legitimate
payment to review. Zero is impossible under that condition.

[GAO describes why false positives matter to legitimate recipients](https://files.gao.gov/reports/GAO-25-108412/index.html).
This offline comparison counts referrals, **not** delayed or denied
payments. Face value is not a loss, saving, review cost or impact estimate.
The calculation is a research tool, not an agency standard.

## Try the grouped handoff

From the source checkout, save this synthetic [cell table](PAYMENT_EXPOSURE.md)
as `burden-cells.json` (one line, UTF-8, one final LF, regular local file
with no symlinks). The digest is for this exact demonstration only.

```json
{"cells":[{"baseline":"not_referred","candidate":"referred","label":"unresolved","payments":2,"usd_cents":5000}],"schema":"lure-payment-cells-v1"}
```

```sh
.venv/bin/python -m lurebench.cli payment-exposure burden-cells.json \
  --expected-sha256 a13ba2baf7b8d7c59126736aef932127593479730226d8785b6d86aaca0aa434 \
  --missed-change -1 --include-burden
```

The result has `basis: "cells"`. The extra benign referral could be worth
as little as 1 cent or as much as 4,999 cents. Both splits are possible
given the $50 total. A private LureScope register containing $10 and $40
instead gives endpoints of 1,000 and 4,000 cents, with the same count.
The `tradeoff` and `burden` ranges need not pair arbitrarily. With those
two private amounts the candidate cannot both remove a $40 miss and add
a $40 benign referral. The $40 payment cannot have both labels.

## Reading the result

Use `--include-burden` once, with `--missed-change K`. Read
`burden.benign_referred` as the **change** (candidate minus baseline), not
the candidate's total. Negative values mean fewer referrals or lower
associated value. The condition is on **net miss count**, not the value
of misses, their identities or a statistical estimate. The example gives:

| K | Possible? | Change in benign referral count |
| ---: | :---: | ---: |
| −2 | Yes | 0 |
| −1 | Yes | +1 |
| 0 | Yes | +2 |
| +1 | No | null |

An impossible K gives `feasible: false` and `benign_referred: null` in
`lure-payment-burden-v1`, not zero. A valid query exits 0 either way.
Omit the new flag for the original report. Any [review budget](PAYMENT_REVIEW.md)
still concerns unconditional uncertainty. Do not expose repeated queries
or small groups publicly; changes in endpoints can reveal private amounts.

## Why these limits are attainable

For a single payment let b and c indicate the two referrals and f the
shared fraud label. A completion changes misses by x = f(b − c) and
benign referrals by y = (1 − f)(c − b). Choose the lowest feasible x on
every row. To reach K take exactly K minus the starting sum of x in unit
steps. At each possible x, look up the smallest allowed y to minimize
burden, or the largest to maximize it.

The only rows with two steps have both decisions unknown. Their y values
at x = −1, 0, 1 are either all zero, or 0, −1, 0 for the lower limit
and 0, 1, 0 for the upper. Thus the cheapest steps first for the minimum,
or the most expensive first for the maximum, respect each row's step
order. Each step changes y by −1, 0 or 1. Multiplying by a positive
amount preserves the sign, so an amount-optimal order can attain the
corresponding count limit too. This does not couple the result to a
particular `tradeoff` amount.

For group totals, fix the completions first. Transferring cents toward
the largest y increases or preserves the upper objective; reverse this
for the lower one. Within a cell the payments are interchangeable, so
each optimum admits a split with all but at most one amount at the
allowed minimum or maximum. The grouped checker can price those steps
without inventing IDs or assuming equal amounts.
