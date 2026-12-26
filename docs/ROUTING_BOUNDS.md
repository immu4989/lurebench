# What do referrals tell us when reviews are incomplete?

**Unreleased · offline · one fixed population.** Reviewing only alerts can
tell you about their contents, but not what the detector missed. Reporting
only resolved cases can also hide the burden on legitimate users. This
calculation combines **all** referrals with a separate random audit of
unreferred cases. It does not decide whether anyone committed fraud.

The [U.S. Government Accountability Office](https://files.gao.gov/reports/GAO-25-108412/index.html)
discusses risks from both false positives and false negatives in payment
programs. [Research on partial verification](https://pubmed.ncbi.nlm.nih.gov/35124189/)
describes the sampling issue in a different domain. The finite-population
calculation below is our application, not a recommendation or validation
by either source. The example uses synthetic mail counts, not payment data.

## A complete accounting for 1,000 unique cases

Of 100 referrals, 18 were confirmed fraud, 72 were benign and 10 were
uncertain or still missing. Of 900 other cases, a fixed uniform sample
of 50 without replacement was entirely cleared.

```sh
lurebench routing-bounds --unrouted 900 50 0 0 --routed 18 72 10 --confidence-bps 9500
```

- `--unrouted`: full non-referral population, sample size, confirmed fraud
  in that sample, unresolved in that sample. The other selections are benign.
- `--routed`: confirmed fraud, confirmed benign, unresolved across the
  entire referred queue. **Count every unreviewed referral as unresolved.**

The [finite audit](FINITE_AUDIT.md) allows 0–50 fraud cases among the 900
non-referrals at 95% confidence. It does not establish that none were missed.

The unreleased LureScope companion provides the same example via
`lurescope referral-worksheet --out ranges.html` and **Try synthetic counts**.
Change the last unflagged count from 0 to 1 (one missing review) and the
upper endpoint rises from 50 to 80. One confirmed fraud instead also gives
80, but raises the lower endpoint from 0 to 1. The worksheet works without
Python after copying; like this CLI, it cannot establish sampling integrity.

| Question | Result | Denominator |
| --- | --- | --- |
| How many referrals could involve legitimate users? | 72–82 cases | Count, not a rate |
| How much fraud reached review (recall)? | 9/34 to 1 | All fraud in scope |
| How often was benign mail referred (false-positive rate)? | 2/27 to 41/466 | All benign cases in scope |
| What fraction of referrals were fraud (precision)? | 9/50 to 7/25 | The 100 referrals |

The lower recall endpoint is 18/(18 + 50), not 18/18. Even if investigators
eventually clear all ten open referrals, nothing in that fact rules out
missed cases. A referral is not a final action, loss prevented or denial.

## How the ranges work

True positives TP range from confirmed routed fraud through confirmed plus
unresolved referrals. False negatives FN range from confirmed sampled fraud
through the finite upper count U, with unresolved selections counted on the
possible-event side. False positives FP equal all referrals minus TP; true
negatives TN equal the non-referral population minus FN.

The tool projects those possibilities onto TP/(TP+FN), FP/(FP+TN) and
TP/(TP+FP). The two first ratios increase with the numerator count and
decrease with the other count. Precision has a fixed denominator. The
endpoints are reduced integer fractions. They need not all be attainable
together. If a denominator could vanish, `undefined_possible` is true;
the displayed endpoints condition on it being nonzero. If it always
vanishes both endpoints are null. Never substitute a zero for a null.

With valid sampling, complete disjoint routing and correct **positive and
negative** adjudications, the single event FN ≤ U suffices for all true
defined rates to lie inside their ranges simultaneously. No second sampling
model for unresolved referrals is assumed. This is repeated-draw coverage,
not the chance a particular decision is right. Biased sampling, repeat looks,
incorrect labels or incomplete frames can invalidate the result.

The Python entry point is `lurebench.routing_bounds.routing_bounds`. The
first four positional counts are the non-referral inputs; pass
`routed_fraud`, `routed_benign`, `routed_unresolved` and optionally
`confidence_bps` by keyword. Use integer counts, at most 10,000 per
population, at least one non-referral and one sampled selection. Zero
referrals are permitted. CLI exit 0 means computed; exit 2 means invalid
arguments. Keep sensitive counts and shell histories private. Do not pool
offices with different sample fractions or treat processing failures as
benign. The ranges describe this frozen cohort, not future traffic.
