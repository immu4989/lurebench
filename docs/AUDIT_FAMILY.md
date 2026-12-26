# How to combine audits when review rates differ

**Unreleased · offline · counts only.** Two offices run the same fraud check.
Office A reviews all 100 cases in its low-risk queue. Office B draws 50 of
900 at random. Suppose all 150 selections are cleared. How many fraud cases
could be in the two queues combined?

Treating the 150 reviews as one uniform draw from 1,000 gives a nominal 95%
upper count of **18**. That calculation is invalid: every case in A was
selected, but each case in B had only a 1-in-18 chance. If exactly 19 cases
in B were fraud and A had none, the probability of observing zero would be
`choose(881,50) / choose(900,50)`, about **33.4%**. The pooled calculation
would understate the total at least that often in this example.

The simultaneous method below gives an upper count of **62**: zero in A and
62 in B. This is an upper confidence limit for a fixed population, **not**
a forecast, an expected count, or a measure of recall.

For another example, run `python3 -B -I -S scripts/run_audit_family_demo.py`
from this checkout, with no dependencies or data files. It compares three
sites with 100/100, 390/400 and 10/500 selections. Pooling gives an invalid
limit of 4, the simultaneous limit is 167 and one unresolved review at
the least sampled site raises it to 235.

## 1. Allocate confidence before sampling

If review capacity is limited, [plan the workload](AUDIT_ALLOCATION.md)
before committing to the site sample sizes.

```sh
lurebench audit-family-budget --sites 2 --confidence-bps 9500
```

This returns `site_confidence_bps: 9750`. Use that value for **both** sites,
even if one plans a census. Choose the populations, common case definition,
duplicate policy, sample sizes, confidence, review rules and stopping time
before any draw or review. Make sure the sites partition the intended
population; never omit a difficult site or count a message in two sites.
The paired LureScope workflow can register and replay the private plans.
The LureBench calculator does not check custody or enforce a protocol.

## 2. Include every site in protocol order

Each `--site` supplies four integers: population, fixed sample size, confirmed
fraud, unresolved selections. Include all skipped, disputed and uncertain
cases as unresolved. The denominator of the final fraction is the sum of
the population sizes, **including sampled units**.

```sh
lurebench audit-family --confidence-bps 9500 --site 100 100 0 0 --site 900 50 0 0
lurebench audit-family --confidence-bps 9500 --site 100 100 0 0 --site 900 50 0 1
```

The second example has one missing judgment at B. The combined upper
fraction becomes **93/1,000**. Neither example establishes review quality.
If a site has no usable label decisions, preserve all its assigned cases as
unresolved; if it has no valid draw, stop. A failed or missing site is not
permission to shrink the registered family.

The JSON result contains `budget`, the ordered site `bounds`, and `totals`.
Valid calculations exit 0; invalid counts and unsupported confidence
configurations exit 2. For Python, use `lurebench.audit_family.family_budget`
or `family_bound` with a list of dictionaries, each containing exactly
`population`, `sample`, `confirmed` and `unresolved`. The single-site
[input limits](FINITE_AUDIT.md) apply **per site**. Aggregate counts may
still be sensitive; avoid storing them in shared shell histories or logs.

## Why the sum has simultaneous coverage

For m = 2–32 sites, let C be the requested family confidence in basis
points (default 9,500). Allocate d = floor((10,000 − C) / m) basis points
of error per site. Require integer C ≥ 1 and d ≥ 1. Compute each site's
[exact finite-population upper count](FINITE_AUDIT.md#calculation-and-interpretation)
with confidence 10,000 − d. Each count fails to cover with probability at
most d/10,000. By the [Bonferroni inequality](https://www.itl.nist.gov/div898/handbook/prc/section4/prc473.htm),
the probability that **any** of them fails is at most m × d/10,000. On
simultaneous coverage, their sum also covers the true combined total.
This does not require independent random draws *between* sites.

The reported floor is 10,000 − m × d. For three sites at 95%, each site
uses 9,834 basis points; the simultaneous floor is 9,502. Two basis points
remain unused. No budget is reassigned based on observed results.

This conservative method requires a fixed simple random sample without
replacement **within each site**, a complete disjoint frame and correct
clearances. It does not correct selection bias, sampling within clusters,
repeated looks, mistaken clearances or unobserved processing failures.
It is not a claim that this interval is shortest. For sampling background,
see [Statistics Canada on stratified sampling](https://www150.statcan.gc.ca/n1/pub/12-001-x/2015002/article/14249/02-eng.htm).
