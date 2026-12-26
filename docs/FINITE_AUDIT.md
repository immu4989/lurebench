# How many missed cases could be in this queue?

**Unreleased · offline · standard library only.** Suppose a team has 1,000
unique messages that were **not** routed for review. Reviewing only the alerts
cannot establish what was missed. If the team can draw a simple random sample
from the entire unrouted queue, it can plan a review budget and put an upper
confidence limit on the **number of fraud cases anywhere in that queue**.

This denominator is the frozen queue, including sampled messages. It is **not**
the number of all fraud cases. This is neither a false-negative rate nor recall.
It cannot predict future mail, certify a detector, or authorize deployment.

## Plan before looking at outcomes

Choose one population, one binary event, one review protocol, a confidence
level and an acceptable upper **count**. Freeze eligibility, de-duplication
and the treatment of failed processing. Do not exclude inconvenient cases.
Store the approved design and the actual frame independently of the operator.
These example limits are illustrative, not recommended thresholds.

```sh
lurebench audit-size --population 1000 --max-total 10 --confidence-bps 9500
```

The smallest sample that could attain this target **if every selection is
cleared** is **238**. It is not a promise that the target will be met. Choose
and register the actual sample size before drawing. Use one uniform draw
without replacement: each subset of the planned size must be equally likely.
Do not substitute cases, redraw, stop when results look good, or select from
the cases people happened to review. A cluster, stratified, convenience or
rolling sample requires another analysis. Repeated audits do not automatically
give simultaneous confidence across time or groups.
For multiple disjoint queues with a separately randomized fixed sample in
each, see [simultaneous multi-site limits](AUDIT_FAMILY.md).

For a Shadow Inbox run, the paired LureScope source branch provides
`lurescope audit-unrouted` to bind the frame, replay the sample and account for
reviews. The standalone commands here **only take counts**. They cannot verify
how those counts were produced. Never pass messages, paths or identifiers.

## Report all selected cases

```sh
lurebench audit-bound --population 1000 --sample 238 --confirmed 0 --unresolved 0
lurebench audit-bound --population 1000 --sample 238 --confirmed 0 --unresolved 1
```

At the default 95% confidence, the first answer is **10/1,000**. A single
missing or uncertain judgment raises it to **17/1,000**. With only 237
selections, even a clean sample gives **11/1,000**. Use the registered size,
not the number of responses. Count everything not positively cleared or
confirmed, including disputes and unavailable evidence, as unresolved.
If none can be cleared, the bound is the entire population. A fully resolved
census returns the observed count.

The JSON `upper_total` includes sampled events; do not add them again.
`upper_fraction` preserves the original population denominator. The CLI
requires integer counts: population 1–10,000, sample 1–population, confirmed
and unresolved nonnegative with sum at most the sample, max-total 0–population.
Confidence is 1–9,999 basis points (9,500 by default). Invalid inputs exit 2.
Python callers can use `lurebench.finite_audit.audit_bound`,
`upper_total` and `minimum_clean_sample`. The inputs and outputs can still be
sensitive, especially for small cohorts.

## What if some clearances were mistakes?

Suppose the approved target is ten events in 1,000 units and **500** were
selected in advance. One outcome remains unresolved, none is confirmed.
Ask how many of the 499 recorded clearances could change the conclusion:

```sh
lurebench audit-margin --population 1000 --sample 500 --confirmed 0 --unresolved 1 --max-total 10
```

The original upper total is **7**. The margin says `last_within: 1`,
`first_exceeding: 2`, `upper_at_first_exceeding: 12`. With one hypothetical
mistake the limit is still at most ten. With two it exceeds ten. This is a
reason to check how clearances were adjudicated, not a reason to relabel cases.

For each possible number m of mistaken clearances, keep the same sample
and confidence, and count confirmed + unresolved + m as possible events.
The first excess occurs when the lower-tail probability at K = target + 1
first exceeds alpha. Use the original count target, including the sample.
If the bound already exceeds it, the first excess is zero and the last
within-target count is null. A target equal to the entire population cannot
be exceeded: both excess fields are null. Equality with the target is within.
The Python API is `clearance_margin(population, sample, confirmed, unresolved,
max_total, confidence_bps=9500)`.

This is a sensitivity analysis, **not an estimate of reviewer error**.
The scenarios are not extra observations or new confidence guarantees.
Do not choose a favorable target, confidence or review budget after seeing
results. The general idea of testing a conclusion under different assumptions
is also discussed in [ICH's sensitivity analysis guidance](https://www.fda.gov/media/148473/download#page=20)
in a different domain. The specific counting method here uses the finite
queue model below, not a clinical-trial procedure.

## Calculation and interpretation

Let N be the number of fixed units, K the unknown event total, n the fixed
sample size, and x the confirmed **plus unresolved** sample count. For a
simple random sample without replacement, use the
[hypergeometric distribution](https://stat.ethz.ch/R-manual/R-devel/library/stats/html/Hypergeometric.html).
For a candidate K, count the samples with at most x events:

```text
F_K(x) = sum_j choose(K, j) choose(N-K, n-j) / choose(N, n)
         where max(0, n-N+K) <= j <= min(x, n, K)
U(x) = largest K for which F_K(x) > (10000 - confidence_bps) / 10000
```

At the true K the chance that the lower-tail probability evaluated at the
true sample count is at most alpha is at most alpha. Increasing K cannot
increase that tail: turn a non-event in the population into an event and
keep the same subset. Thus inversion gives a one-sided upper confidence bound.
Equality at alpha is rejected. The implementation compares integer sample
counts by cross multiplication, not rounded probabilities. The clean planner
finds the first n excluding K = max-total + 1 with x = 0 (or returns one for
a vacuous target). For the example, the probability of drawing zero from
11 events falls from about 0.05015 at n = 237 to 0.04943 at n = 238.

Coverage is **at least** the stated confidence over repeated valid draws
from the same fixed population, not a posterior probability for this result.
It assumes cleared cases are genuinely non-events. Since x is then at least
the true sample event count, replacing uncertainty with possible events can
only increase the bound. No missing-at-random assumption is required. A
mistaken clearance or an incomplete sampling frame can invalidate the claim.

For background see [Wang on exact hypergeometric intervals](https://corescholar.libraries.wright.edu/math/299/)
and the [GAO/CIGIE financial audit sampling discussion](https://www.gao.gov/assets/gao-25-107705.pdf#page=309).
The latter is sampling context from a different domain, not a compliance
requirement or endorsement of this workflow. Tests independently enumerate
small populations and check ties, coverage, planner minimality and large cases.
