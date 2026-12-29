# Fewer missed payments, higher face value

**Source branch only · offline · synthetic data.** The baseline misses two
fraud-labeled payments worth $10 and $20. The candidate refers both but
misses a $500 payment the baseline referred. That's **one fewer miss, but
$470 more in missed face value**. A referral means review, not a payment
decision. These figures do not measure money lost, saved, delayed or blocked.

## Try the two cells

Save this as `cells.json`. Each row groups payments with the same two
decisions and one shared label. The first row adds 1,000 and 2,000 cents.

```json
{
  "schema": "lure-payment-cells-v1",
  "cells": [
    {"baseline":"not_referred","candidate":"referred","label":"fraud","payments":2,"usd_cents":3000},
    {"baseline":"referred","candidate":"not_referred","label":"fraud","payments":1,"usd_cents":50000}
  ]
}
```

```sh
lurebench payment-exposure cells.json
```

Use a regular local file (no symlinks), at most 16 KiB. Supply strict
UTF-8 JSON with exactly the keys shown, no duplicate keys and no IDs.

- Each decision is `referred`, `not_referred` or `unknown`. Supply one
  label (`fraud`, `benign` or `unresolved`), never inferred from decisions.
- Include 1–27 nonempty cells in any order, once per distinct
  `(baseline, candidate, label)` triple. Count each payment once, at most
  10,000 in total.
- Both numbers are positive integers, never booleans or floats.
  Each cell's **total** `usd_cents` must be between `payments` and
  `payments × 100000000000`, inclusive.

## Read the report

The `lure-payment-exposure-v1` report gives exact `payments` and `usd_cents`
for `total` (3 and 53,000 here), `unresolved`, `baseline_unknown` and
`candidate_unknown`. The last three groups can overlap. `incomplete`
counts their union once, in both payments and cents. This allows an
authorized reviewer to reconcile coverage without sharing IDs. The
cells cannot distinguish a missing row from an explicit unknown.

For `baseline` and `candidate`, `referred` counts all referrals,
`missed_fraud` counts fraud not referred and `benign_referred` counts
benign payments referred. Each has a count range and a face-value range.
`change` uses the same metrics, **candidate minus baseline** on the same
payments. Here is `change.missed_fraud`:

```json
{
  "payments": {"low": -1, "high": -1},
  "usd_cents": {"low": 47000, "high": 47000}
}
```

The two top-level ranges explain the net change. `new_misses` are fraud
payments only the baseline referred (1 worth 50,000 cents).
`removed_misses` are fraud payments only the candidate referred
(2 worth 3,000 cents). Equal endpoints mean the result is exact.
Exit 0 means computed, even if inconclusive or unfavorable. Exit 2 means
the command failed. The report never authorizes a payment or enforcement.

## Why the bounds are sharp

Each `unknown` decision can independently go either way. Each `unresolved`
payment can be fraud or benign, but its label must be the same for both
policies. If neither refers one unresolved payment, either both miss
fraud or neither does. Each miss count ranges from 0 to 1, yet the
change is exactly 0. Subtracting separate ranges would give −1 to +1.

For one metric, enumerate the possible decisions and shared label (at
most eight combinations). Score each combination, taking any difference
**before** finding the minimum and maximum. Every payment in a cell
allows the same combinations. Since values are positive, assigning the
minimizing combination to every payment attains the cell minimum for
both count and cents; likewise for the maximum. Choices across payments
are independent, so the cell endpoints add. No individual amounts are
needed. Different metrics' endpoints need not be attainable together.
These are bounds for this fixed set, not confidence intervals or forecasts.

## Can the two changes happen together?

Ask what the missed face value could be **if the candidate misses exactly
one fewer payment**. Use a negative number for fewer, zero for an unchanged
count, or a positive number for more (−10000 through 10000, ASCII digits,
no plus sign, leading zeros or negative zero).

```sh
lurebench payment-exposure cells.json --missed-change -1
```

The optional `tradeoff` object has `basis: "cells"` and `missed_change: -1`.
Here `feasible` is true and `usd_cents` goes from 47000 to 47000.
With `--missed-change 0` the answer is impossible: false and null,
not a zero-dollar change. Both are successful queries. Each of the three
`*_possible` flags asks about a **single common completion**, across *all*
counts, independently of the requested count. "Same" means the number
missed, not the identities. A possible change need not be the real one.

### What grouping loses

Consider one cell of three fraud-labeled payments, both decisions
`unknown`, totaling 300 cents. If all three are actually worth 100 cents,
a change of −1 miss must mean −100 cents. But the cell also permits
amounts 298, 1 and 1. Adding a miss on the largest and removing two
on the smallest gives **+296 cents** at that same −1 count. The cell
limits are −298 to +296 cents; the real register's range can be narrower.
Only the endpoints are guaranteed attainable, not every cent between.

For each payment, enumerate its possible miss changes. They form a
consecutive subset of −1, 0, +1. Start at every minimum. Increasing
one change by one increases total value by that payment's cents. To
reach a given count, choose the cheapest steps for the low endpoint
and the most expensive for the high. Two steps on one payment cost
the same; a single step is always allowed if two are.

For fixed changes, moving cents from lower to higher coefficients
can only increase the result. Reverse the transfer to minimize it.
Within each cell the assignments are interchangeable, so an optimum
exists with every amount but at most one at 1 or 100000000000 cents.
The sum and size determine that multiset. Sort its step prices as
above. Both endpoints increase with count, so the closest reachable
negative and positive counts suffice to test opposite-sign changes.

## Would a change in missed fraud affect legitimate payments?

Add `--include-burden` to `--missed-change K` to
[bound changes in benign referrals at the same K](PAYMENT_BURDEN.md).

## Have time to resolve only a few records?

Use [a fixed review budget](PAYMENT_REVIEW.md) to bound the benefit of
resolving whole records, without receiving their IDs or individual amounts.

## Optional: reproduce the cells with LureScope

Save the synthetic register below as `private/register.json` (UTF-8,
LF line endings, one final newline). Use a trusted `0700` directory and
a regular `0600` file, no symlinks or hard links. The private input limit
is 2 MiB. Include 1–10,000 payments, each with a unique 32-character
lowercase hex ID and an integer value of 1–100,000,000,000 cents.

```json
{
  "schema": "lurescope-payment-register-v1",
  "payments": [
    {"id":"11111111111111111111111111111111","usd_cents":1000,"baseline":"not_referred","candidate":"referred","label":"fraud"},
    {"id":"22222222222222222222222222222222","usd_cents":2000,"baseline":"not_referred","candidate":"referred","label":"fraud"},
    {"id":"33333333333333333333333333333333","usd_cents":50000,"baseline":"referred","candidate":"not_referred","label":"fraud"}
  ]
}
```

```sh
lurescope payment-exposure private/register.json \
  --expected-sha256 cbb0080b6f8183ce5839c91b8daf65586d9082007c5767014cc9a344b06f019f \
  --cells-out private/export.json
lurebench payment-exposure private/export.json \
  --expected-sha256 67df637b4f5dbc7bf69c31c23d2554c4d9756446fe573487e0a0b3567dad8fe2
```

Pins are lowercase SHA-256 of the exact bytes, required by LureScope and
optional in LureBench. LureScope writes only to a new path. It sorts cells
by the triple above and writes compact JSON with sorted keys and a final
LF. The second pin is for that export, **not** the indented example.
LureScope prints the same report plus `cells_sha256` even without
`--cells-out`. A matching pin checks bytes, not label accuracy or whether
the register was complete. Even without IDs, small cells can reveal
individual amounts. Keep the example synthetic.
