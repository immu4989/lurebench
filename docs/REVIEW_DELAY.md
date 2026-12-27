# Did the review queue meet its deadline?

**Unreleased · offline · synthetic example.** Three of four reviews closed.
Did at least 75% close on time? Arrival and closure counts alone can sometimes
settle that question. Here they allow **one to three** on-time closures.

A program team can use this check to monitor review delays alongside fraud
controls. [GAO-26-109093](https://files.gao.gov/reports/GAO-26-109093/index.html)
provides context on timely program delivery and fraud controls. The deadline,
target and calculation here are not GAO requirements or formulas.

## Try it with three periods

Save this as `counts.json`. The target is 7,500 basis points (75%) by the
end of the period **after** arrival.

```json
{
  "schema": "lure-review-counts-v1",
  "within": 1,
  "target_bps": 7500,
  "periods": [
    {"arrived": 2, "closed": 0},
    {"arrived": 2, "closed": 1},
    {"arrived": 0, "closed": 2}
  ]
}
```

```sh
lurebench review-delay counts.json
```

The CLI writes only JSON to stdout (formatted here for readability):

```json
{
  "schema": "lure-review-delay-v1",
  "periods": 3,
  "within": 1,
  "target_bps": 7500,
  "arrived": 4,
  "closed": 3,
  "open": 1,
  "matured": 4,
  "not_yet_due": 0,
  "on_time": {"low": 1, "high": 3},
  "missed": {"low": 1, "high": 3},
  "required_on_time": 3,
  "target_status": "indeterminate"
}
```

Both histories fit the same counts, numbering periods from zero:

- **One on time:** Close a new arrival in period 1. In period 2 close both
  period-0 arrivals late. The other period-1 arrival is overdue and open.
- **Three on time:** Close a period-0 arrival in period 1. In period 2 close
  both period-1 arrivals. The other period-0 arrival is overdue and open.

Only the second history meets the target. Exit 0 means the calculation
succeeded, even for `indeterminate` or `missed`. Invalid input exits 2.
Optionally append `--expected-sha256 HEX` to check the exact input bytes
against a trusted digest. The Python API is
`lurebench.review_delay.review_delay(data: dict) -> dict`.

## What to count

Use one UTF-8 JSON file of at most 256 KiB. Use exactly the input keys
and schema shown above. All numbers must be integers, not booleans.

- `within` is a period offset D from 0 to 3,659. `target_bps` is an
  integer from 1 to 10,000 (10,000 means 100%).
- Supply 1 to 3,660 consecutive periods in time order, starting with an
  empty queue. Include periods with zero arrivals and zero closures.
  A missing period is not a known zero. Do not cut into an existing backlog.
- Count each case once on arrival and at most once on final closure.
  Same-period closure is allowed. Each period's `arrived` and `closed`
  must be between 0 and 1,000,000,000 inclusive. Total arrivals must be
  1 to 1,000,000,000. Through every period, cumulative closures must not
  exceed cumulative arrivals.

An arrival in period i is on time if it closes by the **end of i + D**,
inclusive. D = 0 means the arrival period itself. At the end of the last
period T, only arrivals with i + D ≤ T have **matured**. Include every such
case, even if it closed early or is still open. Exclude all later arrivals
from both the numerator and denominator, even if already closed.

The output's `periods` is the number of periods. `arrived` and `closed`
are totals across the whole window; `open` is their difference.
`not_yet_due` is total arrivals minus `matured`, not a count of open cases.

## Reading the bounds

For M matured cases, `on_time.low` and `on_time.high` are the smallest and
largest possible on-time counts across all assignments of closures to
arrived, still-open cases. No first-in, first-out order is assumed. The
bounds are **sharp**: each endpoint is attainable. Misses include late
closures and overdue open cases, so `missed.low = M - on_time.high` and
`missed.high = M - on_time.low`.

For M > 0, `required_on_time` is `ceil(M * target_bps / 10000)`.

| `target_status` | Meaning |
| --- | --- |
| `met` | Even the low count reaches the requirement. |
| `missed` | Even the high count falls short. |
| `indeterminate` | Some histories meet the target and others miss it. |
| `no_matured` | M = 0. Both ranges are 0–0 and the requirement is `null`. |

If the result is indeterminate, use authorized case records privately to
match arrivals to closures. Do not substitute the midpoint. The range
describes missing links, not probabilities, confidence levels or future
performance. Period boundaries matter: a next-day deadline is not a
24-hour clock. These counts do not establish legal compliance or justify
an automated decision about a person. Keep inputs and results private:
even aggregate counts can reveal sensitive activity in small groups.

## Why both endpoints are attainable

Process closure slots in time order. Include arrivals at the start of each
period. A case is **active** if it is in the matured cohort and its deadline
has not yet passed. All other available cases are **neutral**: closing them
now or later never earns an on-time count for this cohort.

For the upper endpoint, take an active case with the earliest deadline
whenever possible. Consider a maximizing history that makes a different
choice now. Swap the chosen case with the earliest-deadline case's later
slot (possibly left open). Both cases are already available. If the displaced
case is active it has at least as long to close, so the swap loses nothing.
If it is neutral, we gain one now and can lose at most one later.

For the lower endpoint take a neutral case first. Swapping it into the
current slot cannot increase the total: a displaced active case loses one
now and can earn at most one later. If all available cases are active,
take the latest deadline. A displaced case has no later deadline, so
putting it into the later slot cannot increase the count.

These exchanges fix one slot without altering earlier choices or period
totals. Repeat to obtain each greedy history. The prefix check guarantees
there is always a case for each slot. The implementation stores batches
in deadline order and a separate neutral count. Each batch enters and
leaves the deque at most once, with at most one partial batch per period. Each
endpoint takes linear time and space in periods, not cases.
