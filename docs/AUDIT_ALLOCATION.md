# How many reviews should each office schedule?

**Unreleased · offline · before any draw.** Use this to size a fixed audit,
not to decide whether an existing audit can stop. Each office provides a
population size, the maximum number of cases it can review and a reserve:
the number of **confirmed + uncertain + missing** selections to plan for.
The reserve is a scenario, not a prediction or permission to omit cases.

## A staffing decision

Take the [two offices](AUDIT_FAMILY.md) with populations 100 and 900. For
a **new** audit, set capacities of 40 and 90 reviews, and a target upper
count of 62 over the two populations at 95% simultaneous confidence.

```sh
lurebench audit-allocate --site 100 40 1 --site 900 90 1 --max-total 62 --confidence-bps 9500
```

Each `--site` supplies **population, capacity, reserve** in protocol order.
The result schedules 40 and 89 selections. At one possible event per site,
the limits are 10 and 52. Changing the scenario changes the workload:

| Reserve at each office | Minimum reviews | A + B | Best upper count at full capacity |
| --- | ---: | ---: | ---: |
| 0 | 84 | 19 + 65 | 40 |
| 1 | 129 | 40 + 89 | 62 |
| 2 | Infeasible | — | 81 |

The original census-plus-50 illustration uses 150 reviews. It is not an
available option under these staffing caps. The 84-review plan reaches
the same all-clear limit **only under a new design**, moving reviews from
the smaller office to the larger one. Do not retrofit new sample sizes to
already reviewed cases.

Exit 0 means feasible under the stated constraints. Exit 1 returns
`feasible: false`, no schedule, and the upper count at capacity. Exit 2
means invalid input. In Python use
`lurebench.audit_allocation.allocate_reviews(sites, max_total, confidence_bps=9500)`
with a list of dictionaries containing exactly `population`, `capacity`
and `reserve`. No identifiers, labels, API keys or model are needed.

Try a three-office comparison from the source checkout:

```sh
python3 -B -I -S scripts/run_audit_allocation_demo.py
```

With the same reserves and target, the smallest equal sample needs 95
reviews per office (285 total). The allocation of 26, 40 and 134 needs
200. That difference of 85 reviews is specific to this synthetic scenario.

## What is minimized

For 2–32 offices, use the [fixed simultaneous allocation](AUDIT_FAMILY.md)
of confidence. Each office has 1–1,000 units and capacity from 1 through
its population. The reserve is an integer from 0 through the smaller of
10 and capacity. The target is an integer from 0 through the smaller of
512 and the total population. These are computational and workflow limits,
not statistical recommendations.

1. For each site i and allowed sample size s (at least one and at least
   the reserve), define Uᵢ(s) as the [exact upper count](FINITE_AUDIT.md)
   at the site's reserve. Holding the reserve fixed, sampling more cannot
   increase this count: a longer prefix of the same random permutation
   cannot contain fewer events. So if the sum at full capacity is above
   target, the design is infeasible.
2. For each site, keep the least work that attains each distinct relevant
   upper count. This can be found by decreasing sample size as the allowed
   count increases, using exact integer tail comparisons. Larger samples
   giving the same count cannot help.
3. Combine sites in order. For each sum of upper counts keep the prefix
   with fewest reviews, breaking ties by lexicographically smallest sample
   vector. Any remaining choices compatible with a discarded prefix also
   fit its replacement. Thus selecting the best final feasible vector
   minimizes total reviews. Ties depend on order, not an equity criterion.

This is an integer optimization for a **particular bound**, not a claim
of universally optimal sampling. It assumes equal cost per review and
fixed reserves and confidence split. For contrast, [Statistics Canada's
article on constrained sample allocation](https://www150.statcan.gc.ca/n1/pub/12-001-x/2024002/article/00003-eng.htm)
addresses variance minimization, a different objective.

Freeze the protocol, design and confidence before sampling. If all sites
stay within their reserves, the actual bound cannot exceed the projection.
If not, compute and report the actual [family result](AUDIT_FAMILY.md)
with **all** possible events. Do not redraw, omit a site, or lower the
confidence after seeing outcomes. No probability of meeting the target,
case clearance, deployment authorization or assessment of future risk is
implied by a feasible plan.
