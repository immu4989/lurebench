# How many more reviews can arrive without missing a deadline?

**Unreleased · offline · synthetic example.** If arrival timing is unknown,
use `guaranteed_extra`: the largest total safe under **any split** across
eligible periods. If all extra cases arrive in one period i, use
`extra_by_period[i]`. **Do not add these limits**: different periods can
depend on the same slots.

## Run a pinned scenario

Save this [capacity scenario](REVIEW_PLAN.md#define-the-policy-and-count-capacity)
as `scenario.json` in a private directory. Supply the scenario, not a saved
plan. The command runs `plan_review` to establish the baseline.

```json
{
  "schema": "lure-review-capacity-v1",
  "within": 1,
  "periods": [
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 0, "base": 1, "standby": 2}
  ]
}
```

Set `SCENARIO_SHA256` to a trusted SHA-256 digest of the exact file bytes
(64 lowercase hex digits). The pin is optional.

```sh
lurebench review-headroom scenario.json --expected-sha256 "$SCENARIO_SHA256"
```

Here is the result of `lurebench.review_headroom.review_headroom(data)`.
The CLI adds `scenario_sha256` for the exact input bytes and writes compact
JSON to stdout. Both `arrived` and `minimum_added` describe the original
plan: four cases and no standby slots committed.

```json
{
  "schema": "lure-review-headroom-v1",
  "periods": 3,
  "within": 1,
  "arrived": 4,
  "feasible": true,
  "minimum_added": 0,
  "bottleneck": null,
  "committed": {
    "extra_by_period": [1, 1],
    "binding_deadline": [2, 2],
    "guaranteed_extra": 1,
    "weakest_periods": [0, 1]
  },
  "surge": {
    "extra_by_period": [2, 3],
    "binding_deadline": [1, 2],
    "guaranteed_extra": 2,
    "weakest_periods": [0]
  }
}
```

## Read the limits

Periods start at zero. A case arriving in i can close immediately and is
due by the end of i + D, where D is `within` (0 means same-period service).
For P periods, `extra_by_period` and `binding_deadline` each have P − D
entries: only periods 0 through P − D − 1 have deadlines inside the
horizon. `weakest_periods` lists every period attaining the minimum
allowance, `guaranteed_extra`. Keep full integer counts: allowances can
approach 7.32 trillion even though the input arrival limit is lower.

- `binding_deadline[i]` is the first deadline missed if **one more** than
  the allowance arrives in i. It can be later than i + D. With two extra
  cases in period 0, committed slots close all four period-0 cases by
  period 1, but only one of the two period-1 cases by period 2.
- With one extra in each eligible period (`[1, 1]`), six cases compete for five
  committed slots. One misses at period 2. Surge meets every deadline.
  Three extras are safe under surge if all arrive in period 1, but not
  if all arrive in period 0.

## Replay a particular increase

Use the [private handoff](REVIEW_PLAN.md#save-and-verify-a-plan-privately)
to retain the original scenario bytes and produce a separate `plan-review`
file. LureScope's `review-burst` takes those two files and a third file
such as `{"schema":"lure-review-burst-v1","extra":[1,1]}`. Keep all three
as single-link regular files with mode 0600. Use independently retained
pins for those exact bytes. Reformatting JSON changes the pins. Do not
substitute this headroom report for the plan: another minimum-cost plan
can leave a different backlog when standby becomes available.

## Why the guaranteed total is sharp

For an increase in period i, let S(i,e) be scheduled closures before i
plus all available slots from i through e in the selected mode, minus the
original cases due by e. Every extra case released at i is due by i + D.
Its cohort must fit in **every** margin S(i,e) with e ≥ i + D. The
smallest such margin is the limit. The first minimizing e gives the
first missed deadline when the limit is exceeded by one.

To see sufficiency, suppose a deadline is missed at e. Look back to the
activation period, or the first period after the last empty queue since
activation, whichever is later. Call that period j. Every slot from j
through e was used, and at least the scheduled number of original cases
had already closed before j. If j follows an empty queue, no earlier
extra cases remain. A miss therefore requires **more** than S(j,e)
extra arrivals between j and e − D. For a single burst this requires
j = i. For arbitrary timing it requires a total above the smallest
allowance across all j. Putting that total into one weakest period
shows the guarantee cannot be increased. A backwards scan of the
deadline margins computes all limits in linear time and space.

## Assumptions and exits

Start empty. Each case needs one interchangeable slot. Before the first
extra arrival, both modes follow the original scheduled closures exactly.
Detection and activation happen **before service in that same period**,
without advance warning. From then on, close as many cases as possible,
oldest first. Unused slots expire. There is no outage.

- **Committed:** each period's `base + added` from the original plan.
- **Surge:** each period's `base + standby`. Standby already includes
  `added`; do not count it twice.

| Exit | Meaning |
| --- | --- |
| 0 | Baseline feasible, even with zero headroom. |
| 1 | Baseline infeasible. Inspect the original `bottleneck` window. `minimum_added`, `committed` and `surge` are `null`. |
| 2 | Invalid input, file or arguments, or failed pin. No report. |

Keep aggregate counts and results private. These limits assume immediate
staffing and fixed capacity. They do not estimate probabilities, set
review policy or authorize funding.

The [U.S. Department of Labor OIG's UI oversight overview](https://oig.dol.gov/doloiguioversightwork.htm)
describes the tension between timely service and effective checks under
heavy workloads. This synthetic queue model is independent of that work.
It does not measure payment delays or implement agency policy.
