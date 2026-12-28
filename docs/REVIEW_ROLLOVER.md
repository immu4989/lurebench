# Did reviews close on time across two adjacent windows?

**Unreleased · offline · synthetic example.** Adding two `review-delay`
reports misses cases closed on the left but due on the right. They aren't
due yet on the left and aren't open anymore on the right. `review-rollover`
counts these `closed_ahead` cases once in both `matured` and `on_time`.

## Try a handoff

Save this as `pair.json`. Two reviews arrive on the left. One closes
immediately; the other closes on the right. Both are due on the right.

```json
{
  "schema": "lure-review-rollover-counts-v1",
  "left": {
    "schema": "lure-review-counts-v1",
    "within": 1,
    "target_bps": 10000,
    "periods": [{"arrived": 2, "closed": 1}]
  },
  "right": {
    "schema": "lure-review-window-counts-v1",
    "within": 1,
    "target_bps": 10000,
    "opening_overdue": 0,
    "opening_due": [1],
    "periods": [{"arrived": 0, "closed": 1}]
  }
}
```

```sh
lurebench review-rollover pair.json
```

Separately, 0 cases matured on the left and 1 on the right. Jointly,
`carried` is 1, `carried_overdue` is 0 and `closed_ahead` is 1. So 2 matured
and both had to close on time. Bench reports `on_time` 2–2, `missed` 0–0,
`overdue_at_end` 0–0 and `target_status` `met`.

## Check the inputs

Confirm the same queue and period unit, with no gap or overlap. Bench
checks feasibility, not the calendar, completeness or case identities.

- Supply one regular local file without symlinks: strict UTF-8 JSON,
  at most 256 KiB. Use exactly the keys shown per schema, no duplicates.
  Numbers must be nonnegative integers, never booleans.
- Number each side from 0. Include zero rows. Supply at least one period
  per side and at most 3,660 combined. Match `within` (D = 0–3,659) and
  `target_bps` (1–10,000). The deadline is the end of period
  `arrival + D`, inclusive. It never resets.
- Either side can [start empty](REVIEW_DELAY.md) with at least one arrival
  or [start with open cases](REVIEW_WINDOW.md). For the latter, count every
  opening case: `opening_overdue` for deadlines before 0, `opening_due[t]`
  for local deadline t. Keep exactly D buckets, even beyond the window
  (`[]` if D = 0).
- Count all new arrivals and all final closures, including same-period
  closures. Cumulative closures cannot exceed opening plus arrivals so far.
  Left opening plus both sides' arrivals cannot exceed 1,000,000,000.
- Right opening must match cases left open (`carried`), including those
  due before the boundary (`carried_overdue`). Even matching totals can
  imply an impossible deadline mix or a closure before arrival.

## Read the joint report

`lure-review-rollover-v1` reports `left_periods`, `right_periods`, the shared
policy, left `opening`, combined `arrived` and `closed`, and final `open`.
`matured` includes only cases due inside the combined window.

Only three counts have sharp `{low, high}` bounds: `on_time`, `missed`
(matured but late or still open) and `overdue_at_end` (open and due by
the end, including inherited overdue work). Bench assumes no queue order.
Each endpoint is possible, but not necessarily together. Don't add
independent bounds.

Compare `on_time` with `required_on_time` = `ceil(matured × target_bps / 10000)`.
If the low reaches it, the target is `met`; if the high falls short, it is
`missed`; otherwise it is `indeterminate`. With no matured cases the status
is `no_matured` and the requirement is `null`.

## Verify privately

For exact results, use private, single-link Scope registers (1–10,000
cases, ≤2 MiB each). In P periods, `lurescope-review-cohort-v1` accepts
arrivals 0 through P−1. For opening work use `lurescope-review-window-v1`
with at least one negative arrival (minimum −1,000,000,000). Use `null`
for open cases or a closure from `max(0, arrived)` through P−1.

Use unique random IDs (32 lowercase hex digits). Right opening cases
must match exactly the left cases still open, by ID and
`right.arrived = left.arrived - left_periods`. No other ID may repeat.
Use independently approved lowercase SHA-256 pins for the exact register
bytes and a new export path.

```sh
lurescope review-rollover left.json right.json \
  --expected-left-sha256 "$LEFT_PIN" --expected-right-sha256 "$RIGHT_PIN" \
  --counts-out export.json
```

Scope prints `counts_sha256` with its exact summary even without
`--counts-out`. Set `COUNTS_PIN` to that verified digest for the optional
Bench check:

```sh
lurebench review-rollover export.json --expected-sha256 "$COUNTS_PIN"
```

Bench prints only the JSON summary, never a digest. Exit 0 means a valid
report regardless of target status; invalid input exits 2. Keep IDs, pins,
counts and reports private. Small groups can be identifiable even without IDs.

## Why the joint bounds are sharp

Separate **older** cases due before the boundary (including inherited
overdue cases) from **later** cases due at or after it. Every older
case is available no later than any later case. For each later deadline,
subtract the right opening bucket from the corresponding left cohort.
A negative difference is impossible. The difference is exactly the
number closed early on the left. Count them toward the joint target
only if due inside the right window.

Let C(t) be all closures through t on the left, F(t) the number of
forced early closures whose cases were released by t, and Q the older
population minus overdue carryover. Exactly Q older cases must close
on the left. Their greatest cumulative closures through t are
min(Q, C(t)). Their least are the largest positive deficit C(s) − F(s)
through t, or zero if none. If the least ever exceed the greatest, the
handoff is impossible even if boundary totals match.

Both schedules are attainable: prefer older cases until Q close for
the first, or prefer available later cases that must close for the
second. Release order and the prefix checks ensure sufficient cases.
Moving an older closure earlier by exchanging it with a later-group
closure cannot hurt maximum timeliness: the older case was already
available there. Moving it later cannot hurt minimum timeliness.
Apply the [deadline sweep](REVIEW_WINDOW.md#why-the-endpoints-are-attainable)
to these older slots. Either left endpoint can be combined with its
right counterpart: the right starts with exactly the specified deadline
buckets, and the identities of overdue cases cannot affect its score.
Time and storage are linear in periods and buckets, not case volume.
