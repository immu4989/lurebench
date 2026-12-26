# Same queue size, different cases

**Unreleased · offline · synthetic example.** Two policies can both refer
350 of 10,000 cases while changing 200 referral decisions. How much
fraud might each send to review, and how many legitimate cases could
face an extra review? We can estimate **changes in counts** by sampling
only the differences. This is not a way to estimate total fraud or recall.

## Try it with 40 reviews

Freeze both policies and apply them to the **same** 10,000 unique cases.
250 are referred by both and 9,550 by neither. Of the 200 remaining:

| Direction | Population | Uniform draw | Confirmed fraud | Unresolved |
|---|---:|---:|---:|---:|
| Added: only the candidate refers | 100 | 20 | 14 | 0 |
| Removed: only the baseline refers | 100 | 20 | 4 | 0 |

```sh
lurebench referral-shift --both 250 --neither 9550 \
  --added 100 20 14 0 --removed 100 20 4 0 --confidence-bps 9500
```

At 95% simultaneous confidence, the added group contains **46–88**
fraud cases, and the removed group **6–44**. The reported change is
**candidate minus baseline**. Net volume is exactly zero, but the
candidate sends **2 to 82 more fraud cases** to review, with **2 to 82
fewer legitimate referrals** and **2 to 82 fewer missed fraud cases**.
These are linked ranges, not three independent effects. In particular
they say nothing about money saved, investigation outcomes, service
delays or which individuals were harmed.

## How much review time should we budget?

Choose a tolerable **total width** (upper minus lower endpoint, not a
plus/minus radius) before collecting labels. [Statistics Canada](https://www150.statcan.gc.ca/n1/edu/power-pouvoir/ch13/sample-echantillon/5214900-eng.htm)
explains why survey planning starts with required precision. The calculation
below is specific to our four-tail procedure, not a survey recommendation.

For a new audit with 100 changes each way, require at most 40 cases
between the endpoints. Allow up to two unresolved reviews per direction:

```sh
lurebench plan-referral-shift --added 100 100 2 --removed 100 100 2 \
  --max-width 40 --confidence-bps 9500
```

Each triple is **population, maximum reviews, unresolved allowance**,
not the four observed counts in the reporting command. Both allowances
are absolute counts. The minimum is **63 + 63 = 126 reviews**, not the
40 reviews used in the earlier illustration. With both capacities limited
to 60, the best possible worst width is 44 (59 + 59 reviews). That
returns `feasible: false` and exit 1. Exit 0 meets the width target;
exit 2 means invalid inputs. A target of zero requires exact endpoints.

Unless zero reviews already suffice, the planner checks every quota
from 0 to capacity in each direction.
Population, capacity and unresolved allowance are integers from 0 to 1,000,
the latter two at most the population; the target is 0 to 2,000. A
nonempty group at zero quota contributes its entire population to width.
If the target already permits that uncertainty, zero reviews may suffice.

For quota n and unresolved allowance r, set u = min(n, r). For each possible
number of confirmed fraud cases f from 0 through n − u, the width is
U(f + u) + U(n − f) − N, using the exact upper limits defined below.
Making another label unresolved can only widen or preserve the range.
The worst width thus occurs at the largest allowed unresolved count.
The groups' widths add for changes in fraud referred, legitimate
referrals and missed fraud. The net change in referral volume is exact.

Do **not** assume that this worst width falls every time a review is
added. With 69 cases, no unresolved reviews and 95% simultaneous confidence,
43 reviews give worst width 14, but 44 give 15. The discrete limits move
in steps. For each direction the optimizer retains only quotas improving
on every smaller quota. It minimizes total reviews, then combined width,
then added-direction reviews. If infeasible, it returns the smallest width
and the fewest reviews attaining it. This is not an optimization of hours
or a claim that other statistical procedures cannot be narrower.

This precision target is **not** a minimum detectable effect or a promise
that the result will favor either policy. If the unresolved allowance is
exceeded, report the real counts and resulting range. Do not discard
pending cases, change quotas after the draw or declare the plan satisfied.
The width guarantee depends on the allowances. The statistical coverage
guarantee concerns the original sampling procedure, not just runs that
meet these allowances. Never filter to successful runs.

## What makes this comparison valid?

- Freeze the cohort, policy versions, treatment of failures, adjudication
  rules, sample sizes and confidence before drawing. Every case needs a
  stable true status and two binary decisions. Never intersect selectively
  available records or count a missing prediction as a negative.
- Sample uniformly without replacement separately in each direction.
  Allow no substitutions or outcome-dependent stopping. Do not simply
  pool the two samples. Accurate final labels are required. Include missing
  and disputed reviews as unresolved, not as cleared.
- Both directions accept 0 to 1,000 cases each, including an empty group.
  Sample zero gives the whole possible range, not zero fraud. A census
  removes sampling uncertainty but keeps any unresolved labels. The four
  populations must total 1 to 1,000,000 for this aggregate calculation.
  LureScope's private draw accepts at most 10,000 cases in its frame.
  Counts are not anonymized.

## Why four tails?

Unchanged decisions cancel from the count differences. For one direction
with size N, sample n, confirmed fraud f and unresolved u, use the
[finite audit upper bound](FINITE_AUDIT.md) twice. Write U(k) for that
bound given k possible events in the sample. The group fraud count lies
in **[N − U(n − f), U(f + u)]**: unresolved reviews could all be benign
for the first calculation or all be fraud for the second.

At confidence B (1–9,996 basis points), spend floor((10,000 − B)/4)
basis points on each of four upper tails, two for each direction.
The [Bonferroni inequality](https://www.itl.nist.gov/div898/handbook/prc/section4/prc473.htm)
gives the simultaneous coverage floor, even without independence between
the draws. Rounding never increases the error budget. This guarantee is
for one predefined comparison, not a search across policies or groups.

Subtract the removed upper endpoint from the added lower endpoint and
vice versa to bound the change in fraud referred. Negating this change
gives the change in missed fraud. Subtracting it from the known volume
change gives the change in legitimate referrals. Endpoints reverse in
both subtractions. A range containing zero does not establish equivalence.

## Choosing the right tool

Use the paired LureScope source command `referral-shift draw` for a
mixed worklist from a private paired roster. This aggregate command
cannot authenticate the inputs or check the draw. Use [referral bounds](ROUTING_BOUNDS.md)
for absolute performance or [paired comparisons](PAIRED_COMPARISON.md)
for labeled cache replay and a different inferential question.

[GAO's fraud evaluation appendix](https://www.gao.gov/products/gao-26-107609)
motivates assessing controls. [Wang et al.](https://arxiv.org/abs/2201.07849)
use model disagreement for visual comparison. The count procedure here is
our application, not their method, government approval or field validation.
