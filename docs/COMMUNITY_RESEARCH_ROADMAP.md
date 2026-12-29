# Community research priorities — 8 November 2026

## Assessment

LureBench already has extensive typed security scenarios, cache replay,
lineage-aware comparisons and uncertainty. LureScope already has operational
pilots and evidence inspection. The next adoption constraint is not the number
of named capabilities: it is connecting real user workflows, retaining honest
measurement claims, and making the first useful result easy to reproduce.
This is a maintainer assessment, not a user study or a guarantee of popularity.

## What established teams emphasize

| Primary source | Practice relevant here | Project response |
|---|---|---|
| [Anthropic: agent evaluations](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) | Distinguish task, trial, transcript and observed outcome; build regression suites | Preserve failures as reviewed fixtures; do not call replay a fresh trial |
| [UK AI Security Institute: Inspect logs](https://inspect.aisi.org.uk/eval-logs.html) | Retain sample-level scores and evaluation records for analysis | Admit external per-record predictions with explicit bindings instead of demanding a proprietary runner |
| [Promptfoo: retry strategy](https://www.promptfoo.dev/docs/red-team/strategies/retry/) | Reuse target-specific historical failures | Build consented, reproducible regression cases; separate them from unbiased held-out tests |
| [NIST: AI evaluation statistical models](https://www.nist.gov/news-events/news/2026/02/new-report-expanding-ai-evaluation-toolbox-statistical-models) | State assumptions and separate benchmark from generalized performance | Keep coverage, lineage assumptions and uncertainty visible; no universal-winner claims |

These sources motivate the priorities; they do not endorse this project or
establish conformance. The implementation is original glue around existing
LureBench analysis, not a claim to invent prediction interchange or evaluation.

## Implemented in this source milestone

1. [Bring your own predictions](EXTERNAL_PREDICTIONS.md): offline preparation,
   strict complete-score import, non-overwriting private outputs and read-only
   reproduction. No API keys, model downloads or new runtime dependencies.
2. An executable synthetic tutorial connecting imports to existing paired,
   lineage-aware comparisons and LureScope's evidence viewer. It explicitly
   does not measure a real detector.
3. Task-first README navigation and collapsible advanced detail in both repos.
   Source-only behavior remains clearly separate from released/hosted products.

## Next milestones, in priority order

| Priority | Contribution | Acceptance evidence before claiming success |
|---|---|---|
| 1 | Pilot with independent maintainers: an email-security team, a small organization and a research lab | Each reproduces a private baseline/candidate comparison; records setup time, false positives, abstentions and a useful decision, with consent |
| 2 | Native export adapters for an established eval framework | Version-pinned public fixtures; explicit task/score polarity and trial policy; no lost errors, silent ID joins or invented probabilities |
| 3 | Community failure-to-regression library | Defanged/consented cases, license, label review, lineage, expected observable outcome and reproducible test; separate development and held-out sets |
| 4 | Repeated-trial reliability | Preserve individual trial IDs and configurations; account for task dependence and missing trials; never average into the current text-keyed cache implicitly |
| 5 | Independent methodology/security review and release | External issue reports resolved; reproducible source/wheel checks; full CI; supported-version matrix; reviewed migration notes and dependency advisories |
| 6 | Credible public case studies | Measured workflow benefit with uncertainty and limitations, reproducible artifacts, consent to publish, no raw private messages |

The first narrow adapter milestone is now implemented locally:
[Inspect 0.3.291 probability exports](INSPECT_BRIDGE.md), with an SDK-serialized
synthetic fixture, a real no-model reference run, exact ID/text coverage, source
bindings and explicit rejection of unsupported errors, edits and epochs. This is
not general log compatibility or an external user adoption result. Broader formats
and repeated-trial support still require separate reviewed semantics and fixtures.

Repeated-trial accounting now has a separate local [finite-grid workflow](REPEATED_TRIALS.md),
including errors, abstentions and explicit pending slots. It does not infer future
reliability or independently verify actual execution. Population-level repeated-trial
models and independent field studies remain open work. A narrow
[Inspect 0.3.291 multi-epoch profile](INSPECT_BRIDGE.md#individual-epochs-into-a-trial-study)
now preserves the full declared case/epoch grid and supported native sample errors,
without using reduced summaries or a text-keyed cache. Pinned no-model reference
runs exercise both clean and error-containing evidence; partial logs and other
unsupported failure semantics still require separate review.

A local [label-withheld handoff](LABEL_WITHHELD_HANDOFF.md) now separates approved
message text from labels, metadata and original IDs/order, then strictly rejoins
external probabilities. This reduces explicit field leakage during a manual
evaluation handoff; it does not redact messages, prevent contamination, prove
recipient independence or provide a sequestered testbed. Independent, consented
field evaluation remains the adoption milestone.

For a first rehearsal, [count the entire planned pilot roster](PILOT_REPLICATION.md)
before interpreting completion time. The [Census Bureau's discussion of
nonresponse](https://www.census.gov/programs-surveys/acs/methodology/sample-size-and-data-quality/response-rates-definitions.html)
illustrates the risk of drawing conclusions from respondents alone. Our
unreleased tool uses finite counts, not survey weights. Four slots with two
verifications, one setup failure and one missing report allow 2–3 successful
verifications. Withholding the failure raises the returned-only fraction
from 2/3 to 2/2, but the defensible range widens to 2–4 of four; the confirmed
count did not improve. Synthetic rehearsal is not independent participation.

The coordinator can reconcile missing slot numbers and unknown verification
times privately. This addresses a narrow part of [GAO's data reliability
checks, Appendix III](https://www.gao.gov/assets/gao-20-283g.pdf#page=49):
check for absent records and repeated identifiers. It does not verify who
was assigned a slot or whether an unreported attempt occurred.

**Next independent test:** can an evaluator distinguish a late report from
a replaced failure in five minutes? Give them two synthetic updates with
identical counts: in one, a missing slot verifies; in the other, an original
failure becomes a success and the missing slot reports that failure instead.
Compare manual review with `pilot-replication --cutoff` on fresh examples,
alternating the order. Record both decisions, elapsed time and any abandoned
reviews. A faster review that accepts a substitution fails the test. Keeping
the original and the update separate follows the distinction between new
information and error correction in the
[ONS revisions policy](https://www.ons.gov.uk/methodology/methodologytopicsandstatisticalconcepts/revisions/guidetostatisticalrevisions).
This is a proposed usability test, not a measured benefit.

Government and procurement teams can use private evidence to compare candidate
systems; vendors can reproduce regressions; researchers can inspect assumptions;
small organizations can start without cloud accounts. Those are intended use
cases, not claims of government adoption, certification or validated economic
impact. Existing OSCAL exports remain observation-only, not compliance verdicts.

## How the community can help now

### Development regression cases (unreleased)

Use an original, defanged synthetic case when a known development behavior needs
to remain visible during model/configuration changes. This workflow checks a
declared fraud-class decision at a fixed threshold; it does not call a model,
choose a threshold, measure population accuracy or certify an agency use case.

Recent [Anthropic evaluation guidance](https://www.anthropic.com/research/building-strong-safety-evaluations)
emphasizes explicit measures, planned comparisons and complete reporting.
Its [regression-evaluation discussion](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
distinguishes retaining established behavior from measuring new capabilities.
Our implementation applies that distinction to a bounded local fraud-score
workflow; neither source endorses this project. The
[NIST Phish Scale](https://csrc.nist.gov/pubs/tn/2276/final) concerns human detection
difficulty in training, not a substitute for a detector's probability or a grade
this tool can infer automatically.

Start with the deliberately failing synthetic tutorial from a reviewed checkout:

```sh
python scripts/run_regression_demo.py --out ./regression-tutorial
lurebench verify-regressions --dataset ./regression-tutorial/cases.jsonl \
  --plan ./regression-tutorial/plan.json \
  --predictions ./regression-tutorial/predictions.json \
  --report ./regression-tutorial/report.json
```

Six synthetic cases yield four matches, one deliberately mismatched score and
one explicit abstention. The scores are label-based fixtures, not model output.
The tutorial command succeeds when that behavior reproduces. The separate
`verify-regressions` command returns **1** because the retained expectations
remain unmet, even though `matches_replay` is true.

For your own reviewed synthetic cases:

```sh
lurebench prepare-regressions --dataset cases.jsonl --detector-name candidate \
  --context reviewed-config-v1 --threshold 0.5 --out regression-plan.json
lurebench prepare-predictions --dataset cases.jsonl --task fraud \
  --detector-name candidate --context reviewed-config-v1 --out predictions.json
# Fill every prediction from your approved detector; no labels-as-scores shortcut.
lurebench check-regressions --dataset cases.jsonl --plan regression-plan.json \
  --predictions predictions.json --out regression-report.json
lurebench verify-regressions --dataset cases.jsonl --plan regression-plan.json \
  --predictions predictions.json --report regression-report.json
```

Declare a threshold appropriate to your development contract; 0.5 above is an
example, not a calibrated operating point. Predictions must be positive-class
fraud probabilities with the same detector name/context and exact dataset/text
bindings. The existing external-prediction importer enforces complete IDs and
consistent outcomes for identical text. Pending/error/missing rows invalidate
the run rather than producing a partial pass; use the separate repeated-trial
workflow when you need to retain errors and pending work as trial outcomes.

Every case must have a nonblank text, a unique lower-case ASCII ID (1–64
characters), and these explicit metadata declarations:

| Field | Required declaration |
|---|---|
| `meta.evaluation_role` | `development_regression` |
| `meta.synthetic` | Boolean `true` |
| `meta.license` | Nonblank, bounded licensing declaration; independently review rights |
| `meta.family_id` | Nonblank, bounded family reference; preserve all known ancestry |
| `meta.label_review` | `synthetic_fixture` or `human_reviewed`; do not claim review that did not happen |
| `source` / `generator` | Actual declared authorship; AI requires a generator description, human uses null |

The example `data/samples/regression.jsonl` contains original AI-authored,
Apache-2.0 illustrative cases. Labels were not independently adjudicated and the
ordinary review field stays pending. The suite does not authenticate any metadata,
automatically remove private information or grant permission to share text.
Follow DATA.md, obtain rights and review every contribution before publication.

Reports preserve every case, mismatch and abstention. A score exactly equal to
the threshold is positive; an abstention fails its case expectation. Counts
include declared lineage components without claiming independent observations.
There are no confidence intervals, accuracy estimates or deployment verdicts.
Outputs omit bodies and source paths but include case IDs and declared detector
context, which can still be identifying. Keep private outputs protected.

Limits: 1–1,000 cases; dataset up to 4 MiB, each JSONL line up to 64 KiB; plan,
predictions and report each up to 4 MiB. New files are private and non-overwriting;
verification is read-only and checks complete deterministic report bytes.
Use trusted filesystem ancestors and quiescent inputs. This is not an atomic
multi-file snapshot, trusted preregistration, score authentication or execution proof.
Structural JSON schemas ship with the wheel; full semantic checks require the CLI.

Exit 0 means all declared development expectations met (or a plan was prepared);
exit 1 means valid evidence with a mismatch/abstention; exit 2 means invalid input,
I/O failure or a report that does not reproduce. Both corpus builders reject the
exact development-role declaration before review filtering or split assignment.
This leaves ordinary historical split rules unchanged. Removing metadata or
omitting relationships can bypass the guard; an independent held-out study still
requires provenance review and leakage auditing. Never advertise repeated use of
these cases as a fresh held-out evaluation.

The matching LureScope source now also offers `lurescope regressions run` and
`lurescope regressions verify` to score these cases with its actual bundled
data-only detector, without providers. Its private bundle retains the input
snapshot, model-bound prediction context and complete report, and it refuses
enforced production-policy mode. See the “Score the bundled detector locally”
section in that checkout's `docs/EXTERNAL_PREDICTIONS.md`. The consumer's
reverification recomputes probabilities under the same model/code/runtime;
this producer's `verify-regressions` only reconstructs grading of supplied scores.

### Compare candidate changes without cancelling new failures

For a narrow change review, compare baseline and candidate predictions against
the **same exact dataset and declared threshold**:

```sh
lurebench compare-regressions --dataset cases.jsonl \
  --baseline-plan baseline-plan.json --baseline-predictions baseline-predictions.json \
  --candidate-plan candidate-plan.json --candidate-predictions candidate-predictions.json \
  --out change-review.json
lurebench verify-regression-comparison --dataset cases.jsonl \
  --baseline-plan baseline-plan.json --baseline-predictions baseline-predictions.json \
  --candidate-plan candidate-plan.json --candidate-predictions candidate-predictions.json \
  --report change-review.json
```

Each plan comes from `prepare-regressions`; each complete prediction file follows
the external-prediction contract. Both runs are reconstructed from retained
sources, not trusted report totals. Any missing/error/pending prediction, altered
dataset commitment, differing threshold or invalid case rejects the comparison.
Threshold tuning belongs in a separate reviewed calibration study; a larger
pass count here is not evidence of causation or improved population performance.

The report keeps every case, both observed labels and statuses, all nine
pass/mismatch/abstention transitions, declared lineage-component count, and benign
vs fraud breakdowns. Changes are:

| Change | Baseline → candidate |
|---|---|
| `retained` | Passed → passed |
| `regressed` | Passed → mismatch or abstention |
| `recovered` | Mismatch or abstention → passed |
| `unresolved` | Mismatch or abstention → mismatch or abstention |

`no_new_failures` is not `candidate_expectations_met`. A candidate can preserve
every old failure, create no new ones, and still fail the entire known suite.
Exit **0** means every candidate expectation met; **1** means a valid comparison
with at least one candidate failure, including when read-only verification
matches. Exit **2** means invalid inputs, failed replay or publication error.
Neither exit 0 nor a matching replay grants deployment approval.

The existing tutorial now also writes `candidate-plan.json`,
`candidate-predictions.json` and `comparison.json`. Its **label-based artificial**
candidate improves four matches to five by recovering two cases while breaking
the benign security reminder. The change report retains that new failure;
it is not cancelled by the two recoveries. The tutorial driver exits 0 when these
deliberately failing fixture outcomes reconstruct, not when a model is safe.

The report binds all five source files by digest. Reconstruction stages them in
a private temporary directory and rereads originals to reject ordinary changes.
This is not an atomic filesystem snapshot, encryption, actual-execution proof,
trusted time, preregistration or issuer authentication. Originals must be trusted
and quiescent; a self-consistent replacement can fabricate a different run.
Identical contexts/inputs are allowed for self-comparison and do not become new
independent trials. No model, provider, statistical significance or confidence
interval is involved; use the separate paired-panel methodology when appropriate.

Inputs and report are capped at 4 MiB each, with the existing 1,000-case profile.
Output is exclusive and private on POSIX; existing files are never overwritten.
The report omits bodies and local paths, but IDs, detector contexts and hashes may
identify sensitive material. Temporary snapshots contain original input text.
Keep inputs and reports private, and separately review Windows ACLs. The packaged
[comparison schema](../spec/regression-comparison-v1.schema.json) checks structure;
complete semantic verification requires the retained sources and replay command.

This implements a development change-review pattern motivated by the evaluation
sources above and [NIST's measurement guidance](https://airc.nist.gov/airmf-resources/playbook/measure/).
It does not establish external validity, government adoption or NIST conformance.
Neither is a claim of held-out performance or authenticated execution.

### Agency-evaluation follow-up — 19 November 2026

[GSA/NIST's evaluation collaboration](https://www.gsa.gov/about-gsa/newsroom/news-releases/gsa-and-nist-partner-to-boost-ai-evaluation-science-in-federal-procurement-03182026)
emphasizes mission-context testing and reusable guidance.
[NIST AITE](https://www.nist.gov/news-events/news/2026/07/announcing-nists-artificial-intelligence-technology-evaluation-aite)
uses blind data in a sequestered environment. Our inference is to prioritize
independent reproduction, protected held-out evaluation, and trustworthy evidence
intake before adding more profiles. Neither program endorses this repository;
the existing external-prediction template does not technically enforce blinding.

The paired local LureScope milestone hardens Pilot/Shadow and assurance evidence
readers and adds installed-wheel pilot verification. LureBench's current paired
baseline suite was **2,653 passed / 46 skipped** before the subsequent
[bounded leakage-audit work](LEAKAGE_AUDIT.md#bounded-all-or-error-analysis).
The audit now fails without a partial pass when work or output limits are reached,
and refuses to overwrite an existing report. Independent-reference tests retain
the original similarity semantics within those limits.
Shared LureEval receipt validation now rejects contradictions between population,
routing, published slices and gate summaries. The unreleased 1.1.0 portable
[conformance suite](CONFORMANCE.md) includes 33 cases while retaining the original
1.0.0 vector bytes and historical suite/report support. A source signature does
not replace semantic validation or independent sampling/label review.
The next external milestone still requires independent evaluators and approved
data; code alone cannot establish agency adoption or economic benefit.
See the [19 November local verification record](VERIFICATION_2026_11_19.md).

### Reproduction reports

The [30 November verification record](VERIFICATION_2026_11_30.md) adds reviewed
development-case comparison, calibration admission, normalized-text holdout
checks and callback isolation, plus paired consumer risk-claim validation and
honest browser display. These changes address reproduced defects; they are not
new independent studies or evidence of agency adoption. The existing 1,072-record
model study retained all six fold results after callback isolation. Start external
review with the exact retained inputs, supported installed capabilities and
documented remaining advisory/release gaps, not only a passing test count.

Open an issue with a small **synthetic or safely defanged** reproduction, expected
versus observed behavior, software versions and the relevant CLI exit code.
For adapters, include a licensed export fixture and define precisely what its
score means. Never post customer messages, tokens, unredacted traces or private
templates. Use [the security policy](../SECURITY.md) for sensitive disclosures.

Track independent successful reproductions, actionable bug reports, time to first
useful result and recurring usage. Stars and forks are useful signals, not
substitutes for those outcomes. Prioritize evidence that people are helped over
novel names, badges or unsupported claims of being first.
