# How many standby review slots do we need?

**Unreleased · offline · synthetic examples.** Given arrivals and staffing
by period, `lurebench plan-review` finds the fewest extra slots needed to
close **every** review on time. If even full standby cannot do that, it
identifies a window where demand exceeds capacity. It never drops cases
or chooses who should miss a deadline.

## When the extra slots must come early

Save this as `scenario.json` in a private, trusted local directory.
For LureScope verification, both inputs must be regular `.json` files
with mode `0600` (owner read/write only) and a single hard link. Avoid
symlinks anywhere in the paths.

```json
{
  "schema": "lure-review-capacity-v1",
  "within": 1,
  "periods": [
    {"arrived": 2, "base": 0, "standby": 2},
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 0, "base": 0, "standby": 0}
  ]
}
```

```sh
lurebench plan-review scenario.json
```

Period numbers start at zero. The first two cases are due by the end of
period 1. Waiting until then would use both base slots, leaving no way to
close the next two cases by the end of period 2. Activate both standby
slots in period 0, **before any case is due**.

Here is the result of `lurebench.review_plan.plan_review(data)`. The CLI
adds one field, `scenario_sha256`, to this object.

```json
{
  "schema": "lure-review-plan-v1",
  "within": 1,
  "periods": 3,
  "arrived": 4,
  "feasible": true,
  "minimum_added": 2,
  "schedule": [
    {"added": 2, "closed": 2, "open": 0},
    {"added": 0, "closed": 2, "open": 0},
    {"added": 0, "closed": 0, "open": 0}
  ],
  "bottleneck": null
}
```

Read one schedule row per input period. Add arrivals to the previous
period's `open` count, then close as many cases as possible, oldest first.
Use free base slots first, then `added` slots up to that period's standby
limit. `closed` counts both kinds of service. `open` is the remaining
queue, not the number overdue. No paid slot sits idle. `minimum_added`
is the sum of `added`, not the peak staffing level.

## Define the policy and count capacity

- Start with an empty queue. Supply 1 to 3,660 consecutive, complete
  periods in time order, including quiet periods. Do not omit a weekend,
  treat missing counts as zeros or hide an opening backlog.
- Choose one common `within` offset D from 0 to 3,659. Arrivals in period
  i can use slots in i through i + D, inclusive. D = 0 means same-period
  service. With daily periods, D = 1 means by the end of the next day,
  not within 24 hours.
- Cover the last arrival's full deadline, even if it could close early.
  Include D trailing periods with zero arrivals and their actual planned
  capacity. A deadline beyond the last period makes the input **invalid**,
  not infeasible.
- Each case needs one interchangeable slot. Count committed review
  slots as `base` and the **additional** slots you could activate as
  `standby`. Each activated slot costs one unit. Unused slots expire;
  cases can wait, capacity cannot.
- Use exactly the schema and keys shown above. All numbers are integers,
  not booleans or decimals. Each `arrived`, `base` and `standby` is
  0 to 1,000,000,000 inclusive. Total arrivals must be 1 to 1,000,000,000.
  Each file must be strict UTF-8 JSON, at most 256 KiB. Do not repeat keys.

## When enough total slots still fall short

```json
{
  "schema": "lure-review-capacity-v1",
  "within": 1,
  "periods": [
    {"arrived": 0, "base": 3, "standby": 0},
    {"arrived": 3, "base": 1, "standby": 1},
    {"arrived": 0, "base": 0, "standby": 0}
  ]
}
```

There are five potential slots for three cases, but the first three
slots expire before anyone arrives. A valid result, again without the
CLI digest, is:

```json
{
  "schema": "lure-review-plan-v1",
  "within": 1,
  "periods": 3,
  "arrived": 3,
  "feasible": false,
  "minimum_added": null,
  "schedule": null,
  "bottleneck": {
    "start": 1, "end": 2, "required": 3, "available": 2, "shortfall": 1
  }
}
```

For an inclusive window from `start` to `end`, `required` counts arrivals
from `start` through `end - D` (zero for an empty range). These cases must
both arrive and finish inside the window. `available` sums base plus all
standby across the entire window. `shortfall = required - available` must
be positive.
Here, one more slot in period 1 or 2 would suffice. In general a
`shortfall` describes one window, not a system-wide fix. Check the timing
of any proposed capacity change and rerun the full scenario.

## Save and verify a plan privately

The planner writes compact JSON to stdout only. To save it, choose a
**new** filename in a trusted private directory. This shell example sets
a restrictive file mask and refuses to overwrite an existing regular
file. Use 64 lowercase hex digits for each SHA-256 digest. Set
`SCENARIO_SHA256` to the trusted digest of the exact scenario bytes.
The planner's `--expected-sha256 HEX` is optional.

```sh
(
  umask 077
  set -C
  lurebench plan-review scenario.json --expected-sha256 "$SCENARIO_SHA256" > plan.json
)
```

Planner exits: **0** feasible, **1** proven infeasible (keep the JSON),
**2** invalid input or failed pin. The shell can fail before the planner
runs, or create an empty file on error. Do not interpret a shell error as
a bottleneck. Use a fresh path for each attempt.

LureScope requires **two** trusted digests. Keep the scenario pin and set
`PLAN_SHA256` to the SHA-256 of the exact saved CLI output, including
`scenario_sha256` and any final newline. Record each digest at its trusted
source (for example, with `shasum -a 256 plan.json` for the new plan).
Do not take either pin from an untrusted handoff or reformat either file.
The embedded scenario digest is not a plan digest.

```sh
lurescope verify-review-plan scenario.json plan.json \
  --expected-scenario-sha256 "$SCENARIO_SHA256" \
  --expected-plan-sha256 "$PLAN_SHA256"
```

LureScope checks both files and the embedded scenario digest, then removes
that field before calling `lurescope.review_schedule.verify_plan(data, plan)`.
The Python function takes the two objects shown in each example and raises
`ValueError` on invalid input. The verifier CLI prints only the check result
and exits **0** for either verified outcome, **2** on invalid input or
failed verification. For the second example, exit 0 means the shortage
is verified:

```json
{
  "schema": "lurescope-review-plan-check-v1",
  "verified": true,
  "feasible": false,
  "arrived": 3,
  "periods": 3,
  "within": 1,
  "minimum_added": null,
  "shortfall": 1
}
```

For a feasible plan, `shortfall` is `null` and `minimum_added` is the
verified minimum. Verification checks the mathematics, not whether the
staffing assumptions are realistic.

## Why this is a minimum

Number periods from 0 to T. Let A(t) be cumulative arrivals through t
(zero before period 0), D the deadline offset, and C(t) the sum of base
and standby slots in t. With oldest cases first, cumulative completions
must reach A(t−D) by the end of period t. Exchanging two out-of-order
closures never hurts: the older case arrived first and its deadline is
no later than the younger case's. Thus a FIFO schedule suffices.

Work backwards. Set R(T) = A(T−D). At each earlier period use

    R(t) = max(A(t−D), R(t+1) − C(t+1)).

Every feasible plan must complete at least R(t) by then, even with
all future slots available. If R(t) − C(t) exceeds A(t−1), trace the
binding deadline e carried by the recurrence. More cases released at
or after t are due by e than there are slots in [t,e]. This is the
returned bottleneck. Its shortfall is local, not the total number of
cases that must miss a deadline across the whole horizon.

Otherwise work forward. Use available base slots on pending cases,
then add only enough standby to reach R(t). The backward inequalities
ensure this never takes more standby than available, and R(t) never
exceeds arrivals through t. Every case is due by T.

For optimality, compare with any feasible plan. After each period, our
cumulative extra cost is no greater, and any lead the other plan has
in completed cases is at most its extra cost above ours. Both statements
hold initially. Using all available base slots cannot increase the other
plan's lead beyond that bound: either we use the full base allowance or
we have already caught up with arrivals. Any standby slots the other
plan uses can increase its lead by at most their cost. If we still need
standby, the other plan must already have reached R(t). Its extra slots
beyond our spend so far must cover the remaining gap. Each slot we
add shrinks the completion gap and the spending gap together. This proves
both statements by induction. The two passes use linear time and storage
in the number of periods, independent of cohort size.

## Limits

This is a fixed scenario, not an arrival forecast, a shift roster or a
check of [past review delays](REVIEW_DELAY.md). Different case durations,
specialist queues, call-in lead times and partial periods can invalidate
the slot model. Keep even aggregate counts and results private.

[GAO-26-109093](https://files.gao.gov/reports/GAO-26-109093/index.html)
provides context on balancing timely service and fraud safeguards. It
does not prescribe this formula or deadline. The plan does not establish
legal compliance or decide individual cases.
