# Did reviews due this window close on time?

**Unreleased · offline · synthetic example.** Use `review-delay` with window
counts when cases were already open at the start of period 0. If the queue
started empty, use [the original counts format](REVIEW_DELAY.md).

The population is **opening work plus new arrivals**. It excludes reviews
already closed before the window, even if due during it. Do not add the
scores from two adjacent windows: [reconcile the handoff](REVIEW_ROLLOVER.md)
to restore early completions that would otherwise be missed.

## Try two periods

Two cases start open: one already overdue, one due in period 0. Each period
brings one new case and one closure. The target is 75% by the end of the
period after arrival. Save these counts as `counts.json`:

```json
{
  "schema": "lure-review-window-counts-v1",
  "within": 1,
  "target_bps": 7500,
  "opening_overdue": 1,
  "opening_due": [1],
  "periods": [
    {"arrived": 1, "closed": 1},
    {"arrived": 1, "closed": 1}
  ]
}
```

```sh
lurebench review-delay counts.json
```

Bench prints this JSON (reformatted):

```json
{
  "schema": "lure-review-window-delay-v1",
  "periods": 2,
  "within": 1,
  "target_bps": 7500,
  "opening": 2,
  "opening_overdue": 1,
  "arrived": 2,
  "closed": 2,
  "open": 2,
  "matured": 2,
  "not_yet_due": 1,
  "on_time": {"low": 0, "high": 2},
  "missed": {"low": 0, "high": 2},
  "opening_overdue_remaining": {"low": 0, "high": 1},
  "overdue_at_end": {"low": 1, "high": 2},
  "required_on_time": 2,
  "target_status": "indeterminate"
}
```

Both cases due in periods 0 and 1 must close on time to reach 75%. Closing
each on its deadline works. Closing the already overdue case first and
the period-1 arrival second misses both deadlines. The counts fit either
history.

## Prepare counts without IDs

Use exactly the input keys shown (UTF-8 JSON, at most 256 KiB). Use
nonnegative integers, never booleans.

- Supply P consecutive periods (1–3,660), numbered 0 through P−1, including
  zero rows. The inclusive deadline is arrival period plus `within`
  (D = 0–3,659). Set `target_bps` to 1–10,000.
- Count every opening case once: `opening_overdue` for deadlines before 0,
  `opening_due[t]` for deadlines in period t. Supply exactly D buckets,
  retaining deadlines beyond the window; use `[]` for D = 0.
- Count only new arrivals but all final closures. Same-period closure is
  allowed. Cumulative closures must never exceed opening cases plus arrivals
  so far. Opening must be positive; opening plus arrivals is at most one billion.

## Read the result

`matured` counts only deadlines inside the window. Of these, late closures
and still-open cases are `missed`. Later deadlines are `not_yet_due` even
if already closed. Of all cases still `open`, `opening_overdue_remaining`
counts those overdue at entry; `overdue_at_end` also includes matured
cases still open.

Bench assumes no queue order. Each range is a sharp marginal: either
endpoint is possible, but endpoints for different fields need not occur
together. These are not confidence intervals. Compare `on_time` with
`required_on_time` (the target share of matured cases, rounded up).
If the low reaches it, the target is `met`; if the high falls short, it is
`missed`; otherwise it is `indeterminate`. With no matured cases the status
is `no_matured` and the requirement is `null`.

## Check privately when counts are inconclusive

Use a private `lurescope-review-window-v1` register (negative arrivals
for opening cases) and a new export path. Set `WINDOW_PIN` to the approved
lowercase SHA-256 of the exact register bytes. Before running Bench, set
`COUNTS_PIN` to Scope's independently verified `counts_sha256`.

```sh
lurescope review-delay window.json --expected-sha256 "$WINDOW_PIN" --counts-out export.json
lurebench review-delay export.json --expected-sha256 "$COUNTS_PIN"
```

For arrivals `[-2, -1, 0, 1]` with respective closures `[1, 0, null, null]`,
Scope produces the same counts. Its exact `lurescope-review-window-delay-v1`
summary shows a missed target: one on time, one overdue and open
(`closed_late` 0, `overdue_open` 1).
The inherited overdue case closed, leaving just one overdue at the end.

Bench's digest check is optional and its report contains no digest.
Exit 0 means a valid report, not a met target; invalid input exits 2.
Python callers can use `lurebench.review_delay.review_delay(data)`.
Keep even ID-free counts and reports private: small groups can be sensitive.

## Why the endpoints are attainable

For timeliness, initialize the [deadline sweep](REVIEW_DELAY.md#why-both-endpoints-are-attainable)
with opening cases due in the window, in deadline order. Opening deadlines
are strictly earlier than the first new deadline. Previously missed cases
and cases due after the window can absorb closures but cannot score here.
This preserves the same exchange arguments without fabricating an arrival
date for inherited overdue work.

For the remaining overdue counts, take either group: cases overdue on
entry, or all cases due by the end. The members become available no
later than nonmembers. Closing that group first therefore leaves exactly
max(0, group size − total closures). To leave the most members open,
prefer nonmembers whenever possible. At every prefix, the excess of
closures over nonmembers available so far forces at least that many
group closures. This policy increases the group closure count only when
that lower bound increases, attaining the largest prefix deficit or zero.
Each sweep takes linear time in the number of periods and opening buckets.
