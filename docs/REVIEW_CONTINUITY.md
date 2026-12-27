# How long can reviews stop without missing a deadline?

**Unreleased · offline · synthetic examples.** For each possible start
period, `lurebench stress-review` finds the longest **single, unannounced
outage** that still lets every case close on time. It tests the fixed
[review plan](REVIEW_PLAN.md) twice: once with only committed slots after
the outage, and once with all available standby after the outage.

## When standby makes a difference

Save this synthetic scenario as `scenario.json`:

```json
{
  "schema": "lure-review-capacity-v1",
  "within": 1,
  "periods": [
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 0, "base": 0, "standby": 2}
  ]
}
```

```sh
lurebench stress-review scenario.json
```

The command takes the same scenario as `plan-review`, not a saved plan.
To reproduce a limit in `lurescope review-outage`, supply the corresponding
`plan-review` output. Another optimal schedule can have different limits.
Here is the result of `lurebench.review_continuity.review_continuity(data)`.
The CLI adds `scenario_sha256`, the SHA-256 of the exact input bytes, and
writes compact JSON to stdout. Optionally append `--expected-sha256 HEX`
to check those bytes against a trusted digest (64 lowercase hex digits).

```json
{
  "schema": "lure-review-continuity-v1",
  "periods": 3,
  "within": 1,
  "arrived": 4,
  "feasible": true,
  "minimum_added": 0,
  "bottleneck": null,
  "committed": {"max_outage": [0, 0, 1], "critical_starts": [0, 1]},
  "surge": {"max_outage": [1, 1, 1], "critical_starts": []}
}
```

Periods start at zero. Without an outage the plan closes two cases in
period 0 and two in period 1. No standby is committed.

- **Outage in period 0:** The two oldest cases take both period-1 slots
  just in time. Under `committed`, the two newer cases miss their period-2
  deadline. Under `surge`, both close in the two period-2 standby slots.
  Losing periods 0 and 1 would miss the first deadline in either mode.
- **Outage in period 1:** The first two cases are already closed. Only
  `surge` has slots in period 2 for the two new arrivals.
- **Outage in period 2:** Both modes tolerate losing the last period.
  The queue is already empty and no more cases arrive.

## What stays fixed

Use the [capacity scenario rules](REVIEW_PLAN.md#define-the-policy-and-count-capacity).
Start empty and include every period through the last deadline. Each case
needs one interchangeable slot. An arrival in period i can close immediately
and is due by the end of i + `within`, inclusive. An offset of zero means
same-period closure.

1. **Before the outage**, both modes follow exactly the closures in the
   original `plan_review` schedule. Neither can anticipate the outage.
2. **During the outage**, every review slot is lost for one consecutive
   block of whole periods. Arrivals continue and deadlines do not shift.
3. **After the outage**, both modes close as many pending cases as possible,
   oldest first. For each remaining period, `committed` uses up to
   `base + added` from the scenario and original schedule. This can include
   base slots that originally sat idle. `surge` uses up to `base + standby`
   for that period. The standby limit already includes `added`; never count
   it twice. Unused slots expire. Capacity cannot move forward or backward.

For example, suppose one case arrives in period 0 and is due at the end
of period 1. There is just one standby slot in period 0 and one base slot
in period 1. The original plan waits for the base slot. If period 1 is
lost, **both** modes miss: using period-0 standby would require advance
warning. Both report `max_outage: [1, 0]` and `critical_starts: [1]`.

## Why the limits are exact

Let D(t) count all cases due through period t and C(t) be that period's
recovery capacity in one mode. Work backwards from the last period,
where R(last) = D(last). For each earlier period set

    R(t) = max(D(t), R(t + 1) − C(t + 1)).

R(t) counts the closures needed by the end of t if service resumes in the
next period. Fewer would miss a deadline either now or later. This bound
also suffices: the feasible original plan proves that at least R(t) cases
have arrived by t, since neither recovery mode reduces its capacity.
Starting from R(t) or more closures, closing the oldest available cases
in the next period therefore reaches at least R(t + 1). Induction covers
the rest of the horizon.

An outage starting at i and ending at e, inclusive, leaves closures fixed
at the planned total before i. It is tolerable exactly when this total is
at least R(e). R never decreases, so this also covers each earlier
deadline during the outage. As i advances the pre-outage total never
decreases either. A single forward scan finds the first unsafe end for
every start, including starts with no safe period. Each mode takes
linear time and space in the number of periods, regardless of case count.

## Reading the limits

For P periods, `max_outage[i]` is a **duration** from 0 to P − i, not an
end index. A value of 2 means periods i and i + 1 can both be lost.
`critical_starts` lists, in ascending order, exactly the indices where even
one lost period causes a miss. Each start is tested separately. The lengths
cannot be combined into a budget for multiple outages.

| Exit | Meaning |
| --- | --- |
| 0 | The original plan is feasible, even if every start is critical. `minimum_added` counts standby slots in that plan, not recovery slots. |
| 1 | Even without an outage, base plus all standby cannot meet every deadline. The report retains the original `bottleneck` window. `minimum_added`, `committed` and `surge` are all `null`. |
| 2 | Invalid scenario, arguments or file, or a failed digest check. There is no report. |

These are deterministic limits for fixed counts, not outage probabilities
or financial forecasts. The model excludes partial outages, call-in delays
and specialist queues. Standby represents capacity already authorized in
the scenario; the report grants no authority, establishes no legal standard
and gives no operational instructions. Keep even aggregate inputs and
results private.

[FEMA’s Continuity Guidance Circular, p. 24](https://www.fema.gov/sites/default/files/documents/fema_continuity-guidance-circular_082024.pdf#page=24)
provides continuity planning context only. This test and its deadlines
are not FEMA requirements. No agency endorsement is implied.
