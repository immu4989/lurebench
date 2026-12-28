# How many standby slots must we book in advance?

**Unreleased · offline · synthetic example.** Use `lurebench reserve-review`
when a review team must commit staffing **before period 0**. It minimizes
the total slots booked to cover the original workload plus up to K extra
cases **in total**, however they split across eligible periods. Every
reservation costs one unit, even if no extra cases arrive.

- [plan-review](REVIEW_PLAN.md) minimizes standby use for known arrivals.
- [review-headroom](REVIEW_HEADROOM.md) measures what a baseline plan can
  absorb under committed or surge capacity starting at the first extra arrival.
- `reserve-review` chooses one fixed booking per period, up to that period's
  standby limit. From period 0, use `base + reserved` to close as many
  available cases as possible, oldest first. Reservations can serve original
  cases. Unused slots expire; no further standby activates on arrival.

## Cover two extra cases

Save this [capacity scenario](REVIEW_PLAN.md#define-the-policy-and-count-capacity)
as `scenario.json` in a trusted private directory. Keep K out of the file.
With P periods and `within` = D, extras can arrive in periods 0 through
P − 1 − D, even in a quiet period. Each case arriving in i can use slots
from i through i + D inclusive.

```json
{
  "schema": "lure-review-capacity-v1",
  "within": 1,
  "periods": [
    {"arrived": 2, "base": 2, "standby": 0},
    {"arrived": 2, "base": 2, "standby": 2},
    {"arrived": 0, "base": 0, "standby": 0}
  ]
}
```

The planner and verifier each require `--extra` exactly once: one or more
ASCII digits, 0 through 10^13 inclusive, leading zeros allowed, no sign.
For the optional planner pin, set `SCENARIO_SHA256` to the trusted digest
of the exact scenario bytes.

```sh
lurebench reserve-review scenario.json --extra 2 --expected-sha256 "$SCENARIO_SHA256"
```

The four original cases fit on base alone. Book both standby slots in
period 1: they can finish two cases left from period 0, handle two new
extras in period 1, or do one of each. The same two slots cover all three
splits. One valid `lure-review-reserve-v1` result has `arrived: 4`,
`reserved: [0, 2, 0]`, `minimum_reserved: 2` and `lower_bound: [[0, 1, 2]]`.

Read a triple `[i, t, e]` as a minimum purchase in periods i through t.
Count original arrivals from i through e − D, add K, then subtract base
from i through e and all standby after t through e. Here that leaves
4 + 2 − 4 − 0 = 2. Positive contributions sum to `minimum_reserved`
(`[]` for zero). Paid intervals `[i, t]` are sorted and disjoint; full
windows `[i, e]` may overlap. Optimal bookings and proofs need not be unique.

With `--extra 3`, even full standby fails. One possible `bottleneck` is
periods 0–2: seven required, six available, `shortfall: 1`. The minimum,
reservations and lower bound are `null`. A shortage describes one window;
rerun after any staffing change.

## Verify the decision privately

Planner exits: **0** feasible, **1** infeasible (keep the JSON in either
case), **2** invalid. Follow the [private handoff](REVIEW_PLAN.md#save-and-verify-a-plan-privately)
to save this command's stdout as a new `reserve.json`, including
`scenario_sha256` and the final newline. Both files must be single-link
regular files with mode 0600 and no symlinks in the paths. Set `PLAN_SHA256`
to the trusted digest of `reserve.json`. Both digests are required here
(64 lowercase hex digits each). Supply the approved K independently, not
a value copied from the plan.

```sh
lurescope verify-review-reserve scenario.json reserve.json --extra 2 \
  --expected-scenario-sha256 "$SCENARIO_SHA256" --expected-plan-sha256 "$PLAN_SHA256"
```

LureScope prints only a receipt. Exit **0** verifies either outcome;
check `feasible`. Exit **2** means verification failed.

For each eligible i, the verifier subtracts the original backlog entering
i and arrivals in i from booked plus base slots through i + D, starting
at i. Here the margins are 6 − 2 = 4 at deadline 1 and 4 − 2 = 2 at
deadline 2. Use the minimum, `guaranteed_extra: 2`, not their sum.
`first_binding_deadline: 2` is the earliest deadline attaining it. For
a verified shortage both are `null`; read `shortfall` instead.

Start empty and count one interchangeable slot per case. Specialist queues,
unequal case durations and outages can invalidate the guarantee. This is
not a forecast, a staff roster or authority to decide individual cases.

## Why the reservation is minimal

Fix the slots in advance. For any interval [i,e] with e ≥ i + D, all
original cases arriving from i through e − D must use slots in that
interval. All K extra cases could arrive in i. Thus the interval must
cover that original count plus K. Conversely, suppose the oldest-first
queue misses at e. Start at period zero or just after the last empty
end-of-period queue, whichever is later. All slots from this start
through e were used on cases due by e, and at least one such case is
left. This contradicts the interval constraint. Testing every interval
therefore covers every possible split of the extra cases.

Write A, B, U and X for prefix sums of arrivals, base, standby and
reserved slots **strictly before** the argument. For i ≤ t ≤ e,
e ≥ i + D, those constraints require

    X(t+1) ≥ X(i) + A(e+1−D) − A(i) + K
                    − [B(e+1) − B(i)] − [U(e+1) − U(t+1)].

This grants every available standby slot after t in the interval.
Starting at X(0) = 0, the planner takes the largest of X(t) and all
these floors. By induction each prefix is no larger than that of any
valid plan. An older start's floor rises by at most the new standby
allowance, since its set of possible ends only shrinks. A new start
can exceed the allowance only if the entire window is overloaded,
which the planner checks directly. The differences are thus valid
reservations. Taking t = e enforces every original constraint.

For a fixed start, pick the end with minimum B(e+1) + U(e+1) − A(e+1−D)
over e ≥ max(t,i+D), using precomputed suffix minima. Starts with
i+D ≤ t share the same end; keep the largest X(i)+B(i)−A(i) among
them. Later starts each keep their own fixed end until they join this
group. A decreasing queue tracks their maximum, inserting and removing
each start at most once. The planner uses linear time and storage.

Following each strict increase back to its binding X(i), skipping flat
steps, gives the disjoint paid intervals in the proof. Each increment
above X(i) is forced, even with all standby in the rest of its window.
The independent verifier can sum these bounds without trusting the
optimizer or reproducing the same tie breaks.
