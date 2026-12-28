# Local verification — 30 November 2026

Unreleased work on the current source branches. No push, publication, hosted
deployment, agency adoption, certification or authorization to operate is claimed.
Public 0.11.0 artifacts remain unchanged.

## Recovery and scope

The November 20 temporary directories and process handle were no longer present
when this work resumed. Existing source changes were preserved and the relevant
checks were rerun. New logs and artifacts are under
`/private/tmp/lure-build-20261130.1pee0Y`; temporary evidence can be cleaned up by
the host and is not a permanent public archive.

## Build-tool milestone

[Hash-pinned builds](BUILD_ENVIRONMENT.md) separate build tools from runtime
dependencies, verify complete installed inventories and withhold deliverable
artifacts until wheel/source gates pass. The new driver has **51 offline contract
tests per repository**. Source-archive tests now cover both build requirement
files; CI, release artifact builds and portable-core workflows use the driver.

Two real negative runs failed at installation, before backend execution:
`bad-hash-run` rejected an incorrect setuptools digest;
`missing-transitive-run` rejected omitted Hatchling transitive requirements.
No deliverable artifact directories were created. These tests exercised the
actual pinned uv installer, not only mocked command assertions.

Actual public-network setup builds and local-wheelhouse builds succeeded for both
projects. Build inventories were exact: six packages for Bench and one for Scope.
Separate `pip-audit==2.10.1` lookups reported no known build-tool vulnerabilities;
the pinned coverage parser reconciled **6/6** and **1/1** entries, with no missing,
unexpected, changed or skipped packages. These results are dated and do not cover
runtime/model/container dependencies or waive earlier findings.

## Packaging and export work carried forward

Wheel integrity and static release identity checks remain active. A release-order
test initially still searched for the old `uv build` command; it was corrected
to require the producer compatibility gate before `build_locked.py` and before
distribution storage. No capability gate or publication permission was bypassed.

The installed producer panel, offline pilot and HTTP boundary/authentication
smokes passed against the offline-built wheels. The pilot now checks rejection
of contradictory SIEM labels, duplicate case IDs across every export format and
a downgraded flagged LureProof assessment, without network/model-framework imports.

The current public Bench dependency still lacks required source-branch producer
capabilities. Passing paired tests does not remove the coordinated-release
requirement described in Scope's local `docs/PRODUCER_COMPATIBILITY.md`.
The build driver does not publish or change that dependency.

## Final regression and archive evidence

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Bench checkout, Python 3.13.15 | 3,367 | 52 | 15 |
| Bench extracted source archive | 3,361 | 58 | 15 |
| Scope checkout, paired source producer, fresh locked dev/viz environment | 2,591 | 3 | 16 |
| Scope extracted source archive, paired archived producer | 2,591 | 3 | 16 |
| Scope checkout, separately locked public producer | 2,531 | 63 | 16 |

Scope used Python 3.12.13. The public-producer skips are not evidence that public
Bench 0.11.0 supports the paired capabilities. Optional generated/reference
dependencies were not separately installed for this November 30 milestone.
Browser tests: **113 passed**. Changed-file Ruff checks and `git diff --check`
passed.

Final artifacts are in `lurebench-final-dist` and `lurescope-final-dist`, with
records in the corresponding `*-final-work` directories. Wheel checks covered
**211 exact Bench source inputs / 309 total wheel members**, and **183 / 311**
for Scope. Source-archive checks covered **644 Bench / 573 Scope inputs**;
Scope also passed **20 browser-input** checks and content-bound static URL checks.
Both build requirement files were present with exact source bytes.

Final installed-wheel checks passed: producer panel, offline operational pilot,
HTTP/auth/HTML/telemetry boundaries, data-only model loading and browser behavior.
The integrity-before-install portable driver passed locally on macOS arm64 for
each wheel. No Linux/Windows runner or Docker execution is claimed.

These verification records were updated after the tested archives were built.
Rebuilding after documentation changes changes source archive bytes; the retained
build records identify the tested artifact hashes. Local tests do not establish
real-world fraud accuracy, independent reproducibility or government suitability.

## Follow-up: automated build advisory evidence

The separate `--scope build` advisory mode is now implemented. It reuses the
build driver's pure static profile validation without importing a backend,
installing build tools or reading the runtime lock. Both advisory modes retain
source snapshots and reject checkout/snapshot changes before a clean result.
CI configures independent runtime/build jobs across Python 3.11–3.13; a failure
in one inventory does not cancel the other. No remote workflow run is claimed.

There are **26 additional audit contract cases per repository**, including
inexact report rejection, unsuppressed findings, malformed build inputs,
retained-source mutation, CLI selection and independent workflow coverage.
The combined audit/coverage/build tests passed **160 cases per repository**.
Full checkout regressions passed **3,393 / 52 skipped / 15 warnings** for Bench
and **2,617 / 3 skipped / 16 warnings** for paired Scope. Changed-file lint,
mirror equality and whitespace checks passed.

Live advisory checks on November 30 (America/Chicago) reconciled exact inventories:

| Inventory | Checked / expected | Findings | Skipped |
|---|---:|---:|---:|
| Bench build tools | 6 / 6 | 0 | 0 |
| Scope build tools | 1 / 1 | 0 | 0 |
| Bench runtime lock selection, all extras/groups | 89 / 89 | 1 | 0 |
| Scope runtime lock selection, all extras/groups | 53 / 53 | 0 | 0 |

The Bench finding remains `PYSEC-2026-3804` / `CVE-2026-69112` /
`GHSA-4j2p-28q2-5m79` in optional Accelerate 1.14.0, with no fix version returned.
It was not suppressed. Reports are under `bench-build-auto-audit`,
`scope-build-auto-audit`, `bench-runtime-auto-audit` and
`scope-runtime-auto-audit` in the temporary evidence root above. Audit times
are retained in UTC (December 1 UTC corresponds to November 30 locally).

Actual offline builds after profile extraction passed all wheel/source gates;
artifacts and diagnostics are under `bench-audit-dist` / `bench-audit-build-work`
and `scope-audit-dist` / `scope-audit-build-work`. This follow-up did not rerun
the entire archive, installed-wheel, browser or cross-platform suites; the earlier
results above remain scoped to their respective recorded artifacts.

## Follow-up: offline review of retained audits

`scripts/verify_dependency_audit.py` now reconstructs dependency-audit evidence
without a new advisory lookup. It uses complete recorded marker settings,
validates source/digest bindings and exact package/report coverage, and recomputes
findings, counts, stage codes and status. Optional source comparison is explicit.
Selected runtime packages must occur in the retained public lock; build
requirements must match the validated build profile. See the
[reviewer workflow and limitations](DEPENDENCY_AUDIT.md#offline-reviewer-replay).

This adds **75 contract cases per repository**, including cross-environment
marker replay, rehashed false claims, hidden findings, malformed JSON,
changed files and symlink rejection. Real isolated CLI tests installed a Python
audit hook refusing socket operations and subprocess launches; valid clean and
finding-bearing fixtures still replayed without changing their bundles. This
is test instrumentation, not an OS-enforced sandbox or arbitrary-code safety claim.

The 235 combined audit/build/replay cases passed in each checkout and in each
newly extracted source archive. Full checkout regressions passed:

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Bench, Python 3.13.15 | 3,468 | 52 | 15 |
| Paired Scope, Python 3.12.13, locked dev/viz environment | 2,692 | 3 | 16 |

All four retained real November 30 audit bundles replayed with exact source-input
matches. Bench runtime replay still returned exit 1 for its one known finding;
the other three returned 0. No advisory response was refreshed or finding waived.
The CI-style cached `uv tool run --offline` replay also passed for Scope runtime.
Both mirrored implementations matched, changed-file lint and whitespace checks
passed, and the workflow YAML/two-inventory matrix parsed successfully.

Actual local-wheelhouse builds passed the wheel and exact source/archive gates.
Evidence is under `bench-replay-dist`, `scope-replay-dist`, their corresponding
`*-replay-build-work` directories and extracted `*-replay-source` trees. Logs
are `bench-replay-full.log` and `scope-replay-full.log` in the temporary root.
This follow-up did not rerun the full archive, installed-wheel, browser or remote
OS matrix suites. Documentation was updated after artifact verification.

The output explicitly says `authenticated: false` and
`advisories_refreshed: false`. A replacement self-consistent unsigned bundle is
not detectable as forged. No issuer identity, actual execution, trusted time,
freshness, full dependency resolution, agency approval or SLSA level is claimed.


## Follow-up: development-only regression workflow

The producer now provides `prepare-regressions`, `check-regressions` and
`verify-regressions`, with bounded source commitments, explicit synthetic
provenance declarations and complete external-prediction admission. Every case
retains a passed/mismatched/abstained outcome. Abstentions fail expectations;
pending/error/missing rows invalidate the run rather than silently disappearing.

The fixed role `development_regression` is refused by both corpus builders,
before review filtering or split assignment. Ordinary historical split rules
are unchanged. This declaration guard is not contamination detection: removing
metadata, omitting ancestry or using another ingestion path can bypass it.

The six original AI-authored illustrative cases use defanged placeholders and
Apache-2.0 licensing declarations. Their ordinary review state remains pending;
no independent label review, observed incident, model execution or measured
accuracy is claimed. The tutorial's label-based fixtures intentionally retain
four matches, one mismatch and one abstention. Plans/reports have packaged
structural schemas; the producer checks full semantics. Scope documents the
workflow but does not add browser support for these report schemas.

Verification on November 30:

- **57 new producer tests**, including 75 outcome/threshold combinations checked
  against a separate counting oracle and both structural schemas checked with
  the installed reference JSON Schema validator.
- Full Bench checkout: **3,525 passed / 52 skipped / 15 warnings**.
- Full Bench extracted source archive: **3,519 / 58 / 15**.
- Paired Scope, locked dev/viz environment: **2,692 / 3 / 16**.
- Changed-file lint and whitespace checks passed. `uv lock --check --offline`
  confirmed the runtime lock remains current; only schema inclusion changed
  in project configuration, not dependency requirements.
- The hash-pinned local-wheelhouse producer build passed wheel/source gates.
  Its installed, stdlib-only panel check exercised regression replay, abstention
  preservation, the corpus guard and both packaged schemas.
- The installed Scope operational pilot passed against the new producer wheel.
  The real installed regression CLI replayed the six-case tutorial with
  `matches_replay: true`, `expectations_met: false`, exit **1** as intended.

Temporary evidence: `regression-demo`, `bench-regression-dist`,
`bench-regression-build-work`, `bench-regression-source`,
`installed-regression`, and the `bench-regression-full.log`,
`bench-regression-archive.log` and `scope-regression-full.log` logs under the
root above. Scope used the prior `scope-replay-dist` wheel; its runtime code did
not change in this milestone. No fresh Scope archive/browser/remote OS run is
claimed. Earlier dependency-audit snapshots remain historical inputs: adding
schema packaging entries changes Bench's pyproject bytes, so replaying those
older audits with the current Bench `--source` is correctly a mismatch.

All changes remain unreleased and local. These finite synthetic checks support
development and community contributions, not held-out accuracy, authentic
reviewer identity, deployment suitability or government approval.



## Follow-up: actual offline detector regression runs

LureScope now provides `regressions run` and `regressions verify`. It scores a
private snapshot of synthetic-declared development cases with the bundled pinned
data-only detector, passing only text to the scorer. Automatic prediction context
binds artifact, portable inference source, local scoring-wrapper source and
declared runtime. The producer exposes validated case loading and in-memory plan
construction; no dependency requirements changed.

The private five-file bundle retains unredacted cases, plan, predictions, report
and run record. It is **not privacy-minimized or encrypted by this workflow**.
POSIX permissions, exact entries, source/model bindings and full score/report
recomputation are checked. Enforced or invalid production policy modes reject
before inputs/model loading. Missing public producer capabilities fail clearly
without downloads, fallback inference or an output bundle. Windows ACLs and
concurrent hostile filesystem changes are not covered.

The actual six-case run at threshold 0.5 matched five illustrative labels and
flagged the synthetic `security-reminder` case as fraud. Both run and fresh
reverification returned exit **1**, `matches_replay: true` and
`expectations_met: false`. This is preserved development evidence, not an
estimated false-positive rate, validated labeling result or model improvement.
No model or threshold was changed to make the small suite pass.

Verification:

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Bench checkout, Python 3.13.15 | 3,526 | 52 | 15 |
| Scope paired checkout, Python 3.12.13 / locked dev+viz | 2,727 | 4 | 16 |
| Scope extracted archive with archived producer | 2,727 | 4 | 16 |
| Scope separately locked public producer | 2,637 | 94 | 16 |

The new consumer module has 36 collected cases: 35 passed/1 skipped with the
paired producer, while 5 passed/31 skipped with the public producer. The real
public-dependency rejection was checked separately. Skips are not evidence of
public compatibility. The producer adds one read-only in-memory API regression;
138 focused producer regression/corpus/prediction tests passed from its new
source archive. The producer plan/report schemas and consumer run schema passed
reference structural validation; semantic enforcement remains in Python.

Both hash-pinned local-wheelhouse builds passed the wheel and exact source gates.
Installed checks passed for producer panel/regression operations, consumer
data-only model scoring/regression replay with model frameworks forbidden, and
the full offline operational pilot. The consumer installed check confirms the
new schema is packaged, rejects altered predictions and enforces research mode.
Changed-file lint and whitespace checks passed. No remote CI, browser rerun,
full new Bench archive suite, Linux/Windows runner or Docker result is claimed.

Evidence under the temporary root: `bench-local-dist`, `scope-local-dist`,
corresponding `*-local-build-work` records, `*-local-source` extracted trees,
`installed-local-scoring`, `scope-local-regression-final` and the
`*-local-scoring-*.log` files. The early `scope-local-regression-first` was
a development probe before wrapper changes; its identity is not the final
implementation. Final CLI summaries are `scope-local-regression-result.json`
and `scope-local-regression-replay.json`.

This remains unreleased research code. Replaying grading is distinct from
recomputing model probabilities; neither authenticates the issuer or actual
historical execution. The next review identified a separate boundary to address:
the calibration file loaders currently validate IDs/labels but do not consult
the newly introduced development-regression role.


## Follow-up: calibration record admission

Both calibration commands now reject explicitly declared development-regression
cases and non-null review states other than the exact string `approved` before
constructing a detector. An approved review cannot override the development role.
The whole dataset rejects rather than silently filtering rows; diagnostics omit
record bodies/paths, and an existing policy output stays unchanged. Missing/null
review remains permitted for legacy records. This is declaration admission, not
authenticated review, contamination detection, independent sampling or label
validation. The array-only numerical API remains separate; no policy schema,
selection formula, identity format or policy-loader behavior changed.

A new regression test first reproduced detector construction on an approved
development case, then passed with the guard. The producer adds 31 tests covering
both tasks, malformed review metadata, non-mutation and retained legacy behavior.
The consumer adds 12 tests covering pre-model rejection and explicit refusal when
the producer guard is missing. Its existing four-probe compatibility check now
also rejects absent/no-op admission guards. No dependency requirements changed.

Verification:

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Bench full checkout, Python 3.13.15 | 3,557 | 52 | 15 |
| Scope full paired checkout, Python 3.12.13 / locked dev+viz | 2,739 | 4 | 16 |
| Scope full separately locked public dependency | 2,638 | 105 | 16 |
| Bench extracted archive, focused calibration/regression/corpus | 169 | 0 | 0 |
| Scope extracted archive with archived producer, focused bound-policy/compatibility/regression | 107 | 1 | 1 |

Both offline hash-pinned builds passed exact artifact/source gates. Installed
producer checks passed with optional imports blocked. Installed consumer checks
passed with model frameworks blocked, including a real CLI check that rejected
development and pending-review records before model construction while preserving
existing output. Changed-file lint and whitespace checks passed. No new full
archive suite, browser, remote CI, Linux/Windows or Docker result is claimed.

Evidence under the existing temporary root: `bench-calibration-dist`,
`scope-calibration-dist`, corresponding `*-calibration-build-work` records and
`*-calibration-source` extracted archives, `installed-calibration`, and
`*-calibration-*.log`. Archive evidence covers the built snapshot; this later
verification narrative is not part of those exact artifact hashes.

The [scikit-learn threshold-tuning guidance](https://scikit-learn.org/stable/modules/classification_threshold.html)
warns against reusing training observations for threshold selection. This
implementation blocks one known declaration-level misuse, not every form of
data reuse. New external, independently reviewed validation data and coordinated
release review remain required before operational claims. All changes are local
and unreleased.

## Follow-up: case-preserving regression change review

The producer now reconstructs baseline and candidate regression runs from one
exact dataset and the same declared threshold. It retains every case, all nine
pass/mismatch/abstention transitions, benign/fraud strata and declared lineage
count. Recovered cases cannot cancel a new failure. `no_new_failures` and
`candidate_expectations_met` are separate; CLI exit 1 preserves any candidate
failure even when read-only replay matches. Invalid or mismatched evidence exits 2.

The five bounded inputs are privately staged and originals reread before
returning. Output is exclusive/private and contains no bodies or local paths,
but IDs, contexts and hashes may identify material. Temporary snapshots retain
original text; neither staging nor digests establish encryption, atomic capture,
issuer authentication, actual execution or trusted time. Self-comparison is
allowed, without treating it as an independent trial. No statistical significance,
population accuracy, deployment authorization or new browser support is implied.

The synthetic tutorial now explicitly recovers two cases while breaking a
previously passing benign case: total matches rise from four to five, but the
new failure remains visible. Actual CLI verification returned exit 1 with
`matches_replay: true`, `no_new_failures: false` and
`candidate_expectations_met: false`. These are artificial label-based scores,
not observed model improvement. The tutorial driver exits 0 only because the
expected failing fixture outcomes reproduce.

Verification:

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Bench full checkout, Python 3.13.15 | 3,623 | 52 | 15 |
| Scope full paired checkout, Python 3.12.13 / locked dev+viz | 2,739 | 4 | 16 |
| New Bench archive, focused comparison/regression/calibration-preflight | 198 | 0 | 0 |

The new comparison module has 66 collected/passing tests, covering all 18
class/status transitions, net-improvement regression visibility, threshold
boundaries, source/report mutation, redaction, complete coverage, symlinks,
non-overwrite, no model/network work and reference schema validation.

The producer's hash-pinned offline build passed all source/wheel gates, and the
installed comparison/schema checks passed with optional imports forbidden. The
new producer wheel plus the preceding verified consumer wheel passed installed
data-only model/regression checks and the offline operational pilot. Consumer
code did not change in this milestone: its new documentation explains how to use
the producer and explicitly distinguishes prediction comparison from local model
recomputation. No new consumer build/public-dependency run, full archive suite,
browser, remote CI, Docker or other-OS result is claimed.

Changed-file lint, whitespace and unchanged-lock validation passed. The new
producer schema packaging entry changes pyproject bytes, so earlier dependency
audit source bindings remain historical, not current-source matches. Evidence:
`bench-change-review-dist`, `bench-change-review-build-work`,
`bench-change-review-source`, `installed-change-review`,
`change-review-demo`, and `*-change-review-*.log` under the existing temporary
root. This verification narrative was appended after building those artifacts.

The implementation follows the documented separation between development
regressions and broader evaluations, informed by
[Anthropic's evaluation guidance](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
and [NIST's measurement guidance](https://airc.nist.gov/airmf-resources/playbook/measure/).
Neither source endorses the project. Independent real-world validation and
coordinated release remain external requirements; all edits are local.

## Follow-up: bounded Authentication-Results interpretation

Seven regression tests reproduced an actual interpretation defect in the Python
path: comments/quoted values could invent SPF/DKIM/DMARC failure cues, while
valid spacing and method-version syntax were missed. The browser used the same
substring pattern. Both now use bounded comment/quote-aware, per-header parsing
of a documented subset. Literal version-1 failure assertions are distinct from
unsupported/malformed header interpretation and from authenticated sender results.

Unsupported inputs produce a medium `authentication_results_uninterpreted`
inspection cue; a partially parsed header contributes no failure assertions.
Other valid headers remain independently represented. Pass assertions never
lower risk. Raw gateway/header contents are absent from the new cue and minimized
proof, with existing historical proofs left unrescored. No network, DNS lookup,
SPF/DKIM/DMARC verification, gateway-trust configuration or full RFC conformance
claim is introduced. See [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
and the consumer's hardening migration guide for the syntax/trust distinction.

Verification:

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Scope full paired checkout, Python 3.12.13 / locked dev+viz | 2,809 | 4 | 16 |
| Scope full separately locked public dependency | 2,708 | 105 | 16 |
| Scope full extracted archive with archived producer | 2,809 | 4 | 16 |
| Browser suites, checkout | 157 | 0 | 0 |
| Browser suites, extracted archive | 157 | 0 | 0 |

The new Python module has 70 collected/passing tests. Shared fixtures contain
43 explicit cases; a further finite differential test compares 3,003 generated
inputs across Python and JavaScript. The review caught and corrected Unicode
case-folding of ASCII property names. Additional coverage exercises 2,000 bounded
malformed strings, input/depth budgets, untrusted pass assertions, nested messages,
score/evidence separation, no network, and private proof projection. These finite
checks are not complete parser equivalence or formal verification.

The first build was correctly rejected because the new JSON fixture was absent
from the source-archive include list. That list was corrected; failed diagnostics
remain under `scope-auth-build-work`. Intermediate `scope-auth-final-*` and
`scope-auth-verified-*` builds are superseded by `scope-auth-complete-dist` and
`scope-auth-complete-build-work`. The final artifact/source gates passed, including
21 exact browser reproduction inputs. Installed data-only model/proof checks,
43 browser vectors and the operational pilot all passed against
`installed-auth-complete`. Final source extraction is
`scope-auth-complete-source`; logs are `scope-auth-verified-full.log`,
`scope-auth-verified-public.log`, `scope-auth-complete-archive.log`,
`browser-auth-full.log` and `browser-auth-complete-archive.log` under the existing
temporary root. The focused test reran after a formatting-only test adjustment;
the final archive suite covers that exact formatted test.

Changed-file lint, whitespace and content-bound script URL checks passed. The
consumer runtime dependency lock and model artifact are unchanged. The prior
verified producer wheel was reused; no new Bench full suite/build is claimed.
No hosted page, release, remote CI, Docker or other-OS run was performed. This
narrative was appended after the recorded archive build.

A subsequent read-only probe found a separate consistency gap: an unsigned proof
generated with a review cue was still accepted after its risk tier was changed
to low. That is not repaired by this parser milestone; it is the next evidence
validation task. No live message or production decision was involved.

## Follow-up: minimum risk consistency in retained email claims

A synthetic proof carrying an authentication inspection-gap cue was accepted
after its risk tier was changed from review to low. A failing regression test
reproduced that admission gap. Proof verification and all six inbox export
formats now apply a shared lower-bound check to their own stored score/context
claims. At/above threshold or an executable-attachment cue requires high;
other cues or the existing 0.6-of-threshold review band require at least review.
Higher tiers remain allowed. No artifact is rewritten or rescored.

The 85 new tests cover all export formats, unknown future cues, floating-point
boundaries, malformed claims, a 105-case finite comparison with actual triage,
publication refusal without replacing retained evidence, and a genuinely signed
contradictory statement. That statement remains signature-authenticated but
invalid. One existing low-risk integration fixture had a contradictory leftover
context cue; the fixture was corrected without removing its assertions.

This applies the distinction between authentication and checking expected claims
discussed in [SLSA artifact verification](https://slsa.dev/spec/v1.2/verifying-artifacts).
It is an analogous evidence-validation design, not SLSA provenance or a level
claim. Historical contradictory artifacts can now fail intake; the format is
unchanged and absent cues do not establish that an email was fully inspected.

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Scope paired checkout | 2,894 | 4 | 16 |
| Scope separately locked public producer | 2,793 | 105 | 16 |
| Scope extracted source archive, paired archived producer | 2,894 | 4 | 16 |

The pinned offline build and artifact/source gates passed. Actual installed-wheel
model/proof and operational-pilot checks passed, including all-six-export refusal
of a downgraded context claim and acceptance after its tier/action were corrected.
Changed-file lint and whitespace checks passed. The prior verified Bench wheel
was reused; no new Bench suite/build or browser suite is claimed for this Python
milestone. Runtime/model dependencies, scoring and triage routing are unchanged.

Artifacts: `scope-risk-claims-dist`, `scope-risk-claims-build-work`,
`scope-risk-claims-source` and `installed-risk-claims`. Logs:
`scope-risk-claims-preliminary-full.log`, `scope-risk-claims-public-full.log`,
`scope-risk-claims-archive-full.log`, under the existing temporary root.
This narrative was appended after the recorded archive build. A separate browser
presentation follow-up is underway; this milestone does not claim browser
validation parity, hosted availability or independent external pilot validation.

## Follow-up: honest browser risk-claim display

Three new browser regression tests reproduced misleading low-risk presentation
and acceptance of downgraded context claims (after correcting the test predicate
to the actual v0.2 identifier). LureProof summaries now use neutral styling and
explicit reported/unverified risk status, including inside a DSSE envelope.
Bounded admission checks reject contradictory displayed score, label, context,
risk, clean flag and counters. The viewer does not verify the complete schema,
per-attack outcomes, source bytes, detector execution or signatures.

Mandatory warnings cannot be removed by omitting an artifact's own limitations.
They direct reviewers to the full verifier and a separately trusted key. No
cryptographic verification was added to the browser. This addresses evaluation
transparency and interface limitations discussed in the
[NIST AI RMF Measure playbook](https://airc.nist.gov/airmf-resources/playbook/measure/);
it is not a government usability study, endorsement or conformance claim.

Two Python tests compare 540 finite display-admission combinations with the
shared Python lower bound and exercise three actual locally generated proofs.
This includes floating-point boundaries and Unicode code-point length, not an
exhaustive proof of parser equivalence. Browser tests additionally exercise
malformed values, contradictory counters, higher tiers and untrusted DSSE.

Verification: Scope paired checkout and extracted source archive each passed
**2,896 tests, 4 skips, 16 warnings**. Browser checkout and archive each passed
**160 tests, no failures**. The focused Python/browser and source-archive tests
passed **7 tests**. Pinned offline build, artifact/source gates, **22 exact browser
reproduction inputs**, installed browser and installed operational pilot passed.
Changed-file lint, whitespace and content-bound script URL checks passed.
The full public-producer Python suite was not rerun for this browser-only runtime
change; the preceding risk-consistency milestone records its separate result.

Artifacts: `scope-risk-display-dist`, `scope-risk-display-build-work`,
`scope-risk-display-source`, `installed-risk-display`. Logs:
`scope-risk-display-full.log`, `scope-risk-display-archive-full.log`,
`browser-risk-display-full.log`, `browser-risk-display-archive.log`.
The previous verified producer wheel was reused. No new Bench build/suite, live
page, actual-browser interaction, external evaluation or deployment is claimed.
This narrative was appended after the recorded archive build.

## Follow-up: normalized-text holdout admission

A failing test reproduced a duplicate message crossing training/test boundaries
under different declared lineage IDs. The producer's default cross-generator
protocol now refuses any such overlap before training any fold. The versioned
`lower-whitespace-v1` rule compares exact lowercase, whitespace-collapsed strings;
it does not use digest equality, infer paraphrases or remove/reassign records.
Historical `legacy_index` mode keeps its records and reports distinct-text overlap.

The 22 new tests exercise exact/case/whitespace duplicates in a later fold,
all-fold preflight, unchanged inputs/output on refusal, within-partition retention,
non-semantic limits and inclusive work bounds. This follows the train/evaluation
separation described in [scikit-learn's cross-validation guidance](https://scikit-learn.org/stable/modules/cross_validation.html),
not an agency-approved experimental design or absence of unknown contamination.

The real existing **1,072-record** paired study ran locally with no providers or
new generations. All six folds had zero normalized-text overlap. The strict
lineage split reproduced AUC 0.786818 / 0.775610 / 0.925620; historical mode
reproduced 0.582883 / 0.573867 / 0.835222. Historical declared-lineage overlap
remains 245 / 260 / 294. These are different cohort designs, not a paired model
improvement or population-performance claim. The original September report is
unchanged; the new temporary report records inputs, source hashes and runtime.

Verification: **48 focused tests passed** (two known optimizer warnings);
Bench full checkout **3,645 passed / 52 skipped / 15 warnings**; full extracted
source archive **3,639 / 58 / 15**. Pinned build, source/wheel gates, installed
producer negative/positive checks and paired installed Scope model/pilot checks
passed. Lint and whitespace checks passed. No new Scope runtime/build or full
Scope/browser suite is claimed for this producer-only change.

Artifacts: `bench-text-guard-dist`, `bench-text-guard-build-work`,
`bench-text-guard-source`, `installed-text-guard`.
Logs: `bench-text-guard-full.log`, `bench-text-guard-archive-full.log`,
`text-guard-lineage-study.log`; study: `text-guard-lineage-study.json`.
All are under the existing temporary root. The previous verified Scope wheel was
reused. This narrative was appended after the archive build. A separate ordinary
callback-mutation isolation follow-up is underway; no adversarial sandbox,
hosted availability, external adoption or release is claimed.

## Follow-up: cross-generator callback isolation

A failing mutation test reproduced a training adapter clearing its input list
and changing retained records, corrupting fold accounting and potentially later
folds. Cross-generator evaluation now validates/detaches its ordinary input
cohort and gives each training/scoring callback separate nested copies. Targets
and report counts use retained evaluator records, not callback-mutated objects.

Ten new tests cover training/scoring mutation, nested lists/dictionaries, altered
IDs/source/labels/text/ancestry, callback failure and invalid late records before
callbacks. Both split modes retain their intended behavior. The text-leakage test
helper and installed check now alter the original intended corpus explicitly,
rather than mistakenly editing detached callback copies. No assertion or
pre-training rejection was removed.

This extends the existing harness's isolation contract. It does not withhold
labels: the existing scoring adapter still receives a complete Lure. It is not
an in-process sandbox or atomic concurrent snapshot, and only trusted Python
adapters should be used. Subclass identity and schema-external attributes are not
preserved. Independent data-access/methodology review remains necessary.

| Check | Passed | Skipped | Warnings |
|---|---:|---:|---:|
| Focused holdout/isolation tests | 58 | 0 | 2 |
| Bench full checkout | 3,655 | 52 | 15 |
| Bench full extracted source archive | 3,649 | 58 | 15 |
| Scope full checkout paired with updated producer | 2,896 | 4 | 16 |

The pinned offline build and wheel/source gates passed. Actual installed
producer checks exercised callback mutation and cross-partition duplicate
refusal with optional model/provider dependencies blocked. Paired installed
Scope data-only model/proof, operational pilot and browser checks passed.
Changed-file lint and both repository whitespace checks passed.

The existing 1,072-record model study ran again. All six fold results and the
parsed corpus digest exactly match the preceding text-guard study; no new
provider/generation calls were made. This confirms numerical regression behavior
for that local study, not population generalization or independent evaluation.

Final producer artifacts: `bench-isolation-dist`, `bench-isolation-build-work`,
`bench-isolation-source`; paired installation: `installed-isolation`.
The verified consumer remains `scope-risk-display-dist`.
Logs: `bench-isolation-full.log`, `bench-isolation-archive-full.log`,
`scope-isolation-paired-full.log`, `isolation-lineage-study.log`.
Report: `isolation-lineage-study.json`, under the existing temporary root.
This narrative was appended after the producer archive build.

No push, release, hosted deployment, paid provider call, agency adoption or
certification was performed. Public producer 0.11.0 still lacks source-branch
capabilities, so coordinated release review remains necessary. Earlier retained
dependency-advisory findings have not been dismissed or freshly re-audited by
this milestone. Independent, consented external pilot validation remains the
adoption milestone that local implementation cannot substitute for.

## Follow-up: retained dependency alerts and individual Inspect epochs

The retained-alert reconciliation milestone was pushed separately before this
follow-up. Its extracted-source suites passed **3,717 / 58 skips / 15 warnings**
for Bench and **2,964 / 4 skips / 16 warnings** for paired Scope. The 68 focused
comparison tests passed in each repository. Against the retained GitHub snapshots,
Bench kept one affected Accelerate finding and 18 outside-range comparisons;
Scope had 44 outside-range comparisons. These were proposed-lock comparisons,
not new dependency fixes, complete vulnerability audits, default-branch alert
closures, or proof of installed exposure. No advisory was dismissed.

The subsequent local producer milestone adds a separate Inspect 0.3.291
case-by-epoch import into the existing trial grid. It binds the exact declared
plan, dataset and original log; preserves individual scores and native sample
errors without scores; and rejects missing or duplicate coordinates, unsupported
outcomes, edits, retries and changed inputs. Aggregate metrics/reductions are
explicitly not imported or validated. Nothing relaxes the earlier single-epoch
text-keyed prediction contract.

The pinned SDK ran real synthetic three-epoch tasks with network connections
blocked: one clean run and one with an intentional sample error. The latter
retained five scored slots and one error, with both cases' decision flips still
visible. Its reduced scorer summary had only two cases; importing those summary
means would not reproduce the six attempts. These are fixture probabilities,
not model performance. No real model, provider or agency data was used.

Actual verification:

- **257** focused Inspect/trial contract tests passed, including **87** new
  repeated-epoch conversion cases. Both fraud and provenance task declarations,
  duplicate text with different outcomes, exact replay, bounds, private outputs,
  symlinks, ordinary concurrent changes and no SDK/network import were exercised.
- **5** pinned-SDK reference tests passed in the checkout and again from the
  extracted source, including the two new actual repeated-epoch runs.
- The earlier checkout-wide run passed **3,808 / 54 skips / 15 warnings** before
  the final two duplicate-text cases were added; the focused and archived runs
  include those cases.
- The complete extracted Bench source passed **3,804 / 60 skips / 15 warnings**.
  Extra source-archive skips concern unbundled research data; optional reference
  tests passed separately rather than being counted as covered by skips.
- Scope's full paired-source dev/viz suite passed **2,964 / 4 skips / 16 warnings**.
  Scope runtime code was unchanged; its documentation now explains the separate
  producer workflow and the absence of browser trial-report validation.
- Ruff and whitespace checks passed. The existing uv lock check passed with
  112 packages; no runtime dependency or package version was changed.
- Hash-pinned offline builds and wheel/source gates passed. The actual installed
  wheel passed the expanded evaluation smoke outside the checkout with
  optional frameworks (including Inspect) blocked and Python site loading
  disabled. It exercised trial conversion, error exit status, replay, downstream
  evaluation, decision flips, tamper detection and the packaged declaration schema.

Local artifacts/logs are under `/private/tmp/lure-inspect-trials.lzfSWw`;
`bench-source`, `bench-dist`, `installed` and `reference-archive` retain the
tested source/wheel, isolated install and SDK-generated logs. The reference SDK
was installed in a separate test environment, not added as a runtime dependency.
Temporary files may be removed by the host and are not a permanent public archive.

This follow-up remains local and unreleased. Partial/aborted logs, native NaN
unscored sentinels, sample limits and scored-and-errored samples remain explicitly
unsupported. Matching replay does not authenticate execution, prove trial
independence, validate calibration, hide labels or authorize deployment. The
Accelerate advisory and coordinated public-producer release requirement remain
open. No hosted deployment, new Docker/remote-OS run or independent user pilot
is claimed.

## Follow-up: local repeated-trial evidence review

The next consumer milestone adds a reported/unverified view for
`lurebench-trial-report-v1`. It separates scored coverage, errors, abstentions,
pending work, correct/planned responses and answered-only accuracy, with a
per-trial table and explicitly reported case patterns. The existing workbench
layout was retained; evidence labels/warnings use larger text and the table has
a caption, column/row headers and a focusable horizontal-scroll region.

The view checks exact supported fields, integer/work bounds, ratios, class and
per-trial totals, state, and necessary aggregate constraints on case bounds.
It cannot reconstruct case membership or authenticate source hashes from an
aggregate report. Every state remains neutral and unverified, including within
DSSE. Pending completion ranges are not confidence intervals; absent classes and
zero answered denominators stay unavailable. The producer's `verify-trials`
remains the source-based reproduction path.

Actual checks, rather than adoption or compatibility assumptions:

- **1,875** generated two-case/two-trial patterns from the real paired producer
  were accepted with the correct reported state and without authentication.
  The finite grid covers scored positive/negative, abstained, error and pending
  outcomes across both-class and absent-class cohorts. This is bounded coverage,
  not proof for every possible report or an independent statistical validation.
- **5** Python tests cover that grid, exact regeneration of the checked-in
  synthetic tutorial report, and rejection of invented perfect zero-denominator
  accuracy. The fixture contains no real model output or private message.
- **166** JavaScript tests passed in the checkout and extracted source, including
  the new display, malformed/inconsistent claims, ordering, DSSE, browser-global
  execution and actual UI file-intake rendering. The renderer escapes supplied
  text, clears old rows, uses producer-specific replay guidance and sends no
  evidence-upload request in the test.
- Full paired Scope checkout and extracted-source suites each passed
  **2,969 / 4 skips / 16 warnings**. The separately installed public-producer
  suite passed **2,858 / 111 skips / 16 warnings**; those skips are not evidence
  that public Bench 0.11.0 has the new trial/import capabilities.
- The hash-pinned offline build, wheel/source gates, and **24** exact browser
  source-distribution inputs passed. Ruff, whitespace and content-bound script
  URL checks passed. The evidence script hash is
  `bae5df5c72c97d3d6e5c6dec9199f761dffe32d5f43a7d8becfa58dfbb868f3a`.
- Installed local wheels passed browser/model/pilot checks outside the checkout.
  The model check blocks optional frameworks. A retained real synthetic Inspect
  run from the previous milestone was evaluated by the installed producer, then
  parsed by the installed browser asset: five scores, one error, three trial rows,
  and two decision-flip cases remained visible. Evaluation returned the expected
  exit **1** for recorded errors; source replay returned **0** with
  `completed_with_errors`, not a performance pass.

Artifacts are under `/private/tmp/lure-trial-view.om8fRI`: source/wheel builds,
`scope-source`, isolated `installed`, complete test logs, the tutorial sources,
and `installed-inspect-trial-report.json`. No paid model calls, external messages,
push, publication, new hosted behavior or remote-OS testing occurred. Screenshot
and assistive-technology inspection were not performed; browser automation was
not installed. JavaScript VM/UI tests do not establish visual or accessibility
conformance. The website work stayed in the existing local checkout and was not
registered or published through another host.

## Repeated-trial comparison push verification (2026-12-01)

The same-case baseline/candidate comparison keeps newly observed and recovered
case patterns separate, even when aggregate accuracy is unchanged. Pending
evidence stays unresolved; trial ordinals are not paired randomness. This is
descriptive evidence reconstruction, not significance testing, authenticated
execution or deployment approval. LureScope's browser supports the aggregate
trial report, not the more identifying comparison report.

Before pushing the combined Inspect import, repeated-trial browser view and
comparison changes:

- Full LureBench checkout: **3,867 passed / 54 skipped / 15 warnings**.
- Full LureScope checkout against the local producer:
  **2,969 passed / 4 skipped / 16 warnings**.
- All **166** browser JavaScript tests passed; content-bound script URLs passed.
- Changed Python files passed Ruff, and both repositories passed whitespace checks.
- LureBench's dependency lock check passed offline.
- A fresh hash-pinned offline LureBench build passed wheel and source-distribution
  gates. Its isolated installation passed the expanded command/replay checks,
  including comparison generation, exact replay and tampered-report rejection.
- The installed LureScope browser assets passed their checks alongside that
  producer. The Scope wheel was the previously verified local milestone build.
- The synthetic comparison tutorial retained equal 50% answered accuracy on
  both sides while exposing one newly wrong case and one recovered case.

Logs and the fresh producer package are retained locally under
`/private/tmp/lure-trial-compare.pZtHxC`. The first build attempt could not access
the dependency cache; an approved offline retry succeeded. These checks used no
paid model calls. Skipped optional checks, existing dependency warnings, visual
and assistive-technology review, external pilot validation, and coordinated
release review remain limitations. This record does not assert that GitHub CI,
a main-branch merge, hosted deployment or package publication has occurred.

## Frequency-sensitive repeated-trial comparison follow-up (2026-12-01)

An opt-in `compare-trials --count-changes` v2 report now detects count changes
within cases whose binary failure patterns did not change. Its synthetic example
keeps 50% answered accuracy and identical binary patterns on both sides, yet
exposes one case moving from one to three wrong answers and another recovering.
Correct, wrong, abstention, error and combined no-decision count directions remain
separate, with task-specific class summaries.

Candidate-minus-baseline ranges are sharp marginal bounds over unrestricted
pending completions of the fixed grids, not confidence intervals, jointly
attainable multi-metric bounds, severity weights or deployment decisions.
Abstention can be operationally appropriate. An empty class supplies no evidence
about that class. The default v1 producer remains byte-compatible; strict replay
dispatch supports both schemas and rejects unknown/malformed schema declarations.
The browser supports neither comparison schema.

Verification completed locally:

- **86** focused comparison tests passed, including exhaustive independent
  enumeration of all **625** two-trial partial-grid pairs and their terminal
  completions, maximum 100-trial endpoints, task polarity, absent classes,
  unresolved zero-boundary changes, ordinal permutation, forged counts,
  schema downgrade attempts, bounded I/O and network/framework exclusion.
- A frozen SHA-256 check reproduces the previously pushed v1 synthetic report:
  `f943eccea8bcb903c3fa8b9601fd9b9732db4d1877f503c08012527f42530b29`.
  The old default tutorial and automatic replay still pass unchanged.
- Full Bench checkout: **3,896 passed / 54 skipped / 15 warnings**.
  Full extracted source: **3,890 passed / 60 skipped / 15 warnings**.
  The archive run confirmed imports from the extracted package.
- Full Scope checkout paired with the local producer:
  **2,969 passed / 4 skipped / 16 warnings**.
- Hash-pinned offline Bench builds passed wheel/source gates. The isolated wheel,
  outside the checkout and without optional model frameworks, passed expanded
  installed command checks for v1/v2 generation, exact replay and forged bounds.
  The archive's check script also passed against the same installed package.
- Installed Scope browser assets from the prior verified local wheel still
  passed their checks alongside the updated producer. This is not new comparison
  browser support or verification of a hosted/public package.
- Ruff, whitespace and offline dependency-lock checks passed. No dependencies
  were added; schemas and usage examples are included in the source changes.

Retained evidence: `/private/tmp/lure-trial-frequency.CXvOXT`, including the
synthetic tutorial, complete logs, extracted source and isolated installation.
The tested Bench wheel SHA-256 is
`c98006debe4589f67bc13199e3c620abc580af61124fffe9a4d57bfdc6df7906`.
No paid inference, remote changes, publication or field validation occurred.
Existing warnings/skips remain explicit; this milestone does not establish
government adoption, statistical significance or external deployment safety.

## Private repeated-trial handoff follow-up (2026-12-01)

The source producer now offers a separate label-withheld repeated-trial exchange
bound to an existing trial plan. The share contains opaque, plan-bound HMAC IDs,
exact message text, explicit task/positive-class semantics, detector context and
trial count. Original IDs/order, labels, source metadata, threshold and dataset /
trial-plan digests remain out of the exported fields. This is field withholding,
not anonymization or proof of a blind, independent evaluation: message content and
duplicates remain visible, and the private mapping secret is not encrypted.

Conversion retains every scheduled coordinate, including errors, abstentions and
explicit pending work. It reconstructs the share, privately rejoins IDs and uses
the existing full-grid evaluator on captured inputs. A separate private receipt
binds original sources, mapping, request, template, response and converted bytes.
Read-only verification reproduces both outputs; incomplete/error-filled evidence
can reproduce without becoming a successful or completed evaluation.

Verification completed locally:

- **218** focused handoff/trial tests passed, covering the new protocol and the
  unchanged single-response workflow. New coverage includes an independent HMAC
  reference, withheld fields, fresh mappings, exact source bindings, both task
  polarities, duplicate text, response permutations, missing/duplicate/foreign
  coordinates, invalid scores and JSON, private-plan permissions, symlinks,
  changed inputs/outputs, partial writes, nested-output rejection, schemas,
  CLI states, and network/model-framework exclusion.
- Full Bench checkout: **3,969 passed / 54 skipped / 15 warnings**.
  Full extracted source: **3,963 passed / 60 skipped / 15 warnings**;
  imports were confirmed to use the extracted package.
- Full paired Scope checkout: **2,969 passed / 4 skipped / 16 warnings**.
- The real synthetic tutorial prepared and reproduced six slots with three fixed
  scores, one timeout, one abstention and one pending result. It made no model
  call and reported `incomplete`, not a detector-performance claim.
- A hash-pinned offline Bench build passed source and wheel gates. The expanded
  check script from the source archive passed against the isolated installed
  wheel outside the checkout: preparation/share replay, private rejoin,
  incomplete conversion, exact replay, altered receipt rejection and all three
  packaged handoff schemas.
- Installed producer evaluation of the tutorial outcomes reproduced exactly.
  The installed Scope browser asset displayed three trial rows, the timeout,
  abstention and pending slot as `Reported incomplete · unverified`, with a
  neutral tone and no authenticated-signature claim. The existing installed
  browser asset checks also passed. This is not new browser support for handoff
  requests, responses, private mappings or conversion receipts.
- Ruff, whitespace and offline dependency-lock checks passed; no dependencies
  or paid-provider paths were added.

Evidence is retained under `/private/tmp/lure-trial-handoff.tVUZdM`, including
complete logs, source/wheel builds, isolated installation and tutorial evidence.
The tested Bench wheel SHA-256 is
`9fa87e803a4b8447af14aebc3b21d7292e32086e3c0588055169dbf26926f564`.
No real private data was exported, no upload or external coordination occurred,
and no changes were pushed or published. Existing skips/warnings, external pilot
validation, independent security/methodology review and coordinated release
remain outside this local verification.

## Offline recipient for label-withheld trials follow-up (2026-12-01)

LureScope now declares its exact bundled model/code/runtime identity, accepts only
matching approved fraud-task shared requests, and scores each scheduled coordinate
using a fresh text-only object. It receives neither assessor labels nor the private
mapping. A new producer-side shared-input admission API validates opaque IDs, exact
request/template bindings and the complete untouched pending grid without private
source evidence. Neither admission nor declared identity authenticates a supplier.

The runner is research-only, data-only and deterministic: no custom model, provider,
score cache, automatic retry or hidden verification calls during the initial run.
Explicit verification recomputes every coordinate without changing retained files.
Handled scoring failures and invalid probabilities remain explicit error rows.
Text, total scheduled text work, JSON and filesystem budgets are enforced before
model loading/scoring; production-enforcement modes and mismatched declarations
reject. Repeated deterministic answers are not independent stochastic evidence.

Verification completed locally:

- **254** focused producer handoff/trial tests passed; **68** paired consumer
  handoff/regression tests passed with **2** expected public-only skips.
  Coverage includes real portable scoring and private rejoining, text-only scorer
  inputs, exactly one initial call per coordinate, explicit verification calls,
  missing capabilities, policy guards, unsupported provenance, identity mismatch,
  cumulative work limits, invalid scores, execution errors, input/output changes,
  private permissions, symlinks, partial publication and create-only outputs.
- Full Bench checkout: **4,005 passed / 54 skipped / 15 warnings**.
  Full extracted Bench source: **3,999 passed / 60 skipped / 15 warnings**.
- Full paired Scope checkout and extracted source each passed
  **3,002 / 5 skips / 16 warnings**. Extracted imports were confirmed to use
  the extracted producer and consumer packages.
- The public-producer suite passed **2,868 / 135 skips / 16 warnings** with the
  installed public Bench 0.11.0 and the existing visualization-enabled environment.
  Public Bench was confirmed to lack the new handoff module; these skips are not
  compatibility evidence for unreleased commands. An earlier run erroneously
  enabled visualization tests in the ordinary environment without Pillow and
  produced five setup errors; that failure log is retained. No test was weakened
  or dependency silently installed to obtain the corrected result.
- The actual synthetic demo used the bundled detector for **6 initial local
  scoring calls and 6 explicit re-verification calls, with 0 provider calls**.
  Its response was privately rejoined and its trial report reproduced. This is
  not held-out accuracy, an external pilot or independent supplier execution.
- Hash-pinned offline producer/consumer builds passed source and wheel gates,
  including **24** exact browser source-distribution inputs. Both installed
  packages passed checks outside the checkouts; the consumer model check blocks
  executable model frameworks while exercising actual scoring, private rejoin,
  altered-output rejection and the production-policy guard.
- The installed evaluator reproduced the retained source demo exactly. Its
  downstream report displayed through the installed browser as
  `Reported completed · unverified`, with no authenticated-signature claim.
  The runner's own bundle is not a browser-supported artifact.
- Ruff, whitespace and both offline dependency-lock checks passed. No runtime
  dependencies, paid inference, remote updates, publication or external
  coordination were added.

Artifacts and complete logs: `/private/tmp/lure-recipient.CYktw4`.
Tested wheel SHA-256 values:

- Bench: `f36d939837ab1538d5463e03bc5f0c04fae4cfe91eda28333096f13ed4db08f8`
- Scope: `77d345cdb05781bef1eab6efb3b9a5af786e70fb87bdeed19ea3f077d8ee77b7`

The existing warnings, optional/unreleased skips, local-platform scope, lack of
execution attestation and need for independent methodology/security review remain
explicit limitations. No deployment, government adoption or compliance claim is
established by this local workflow.

## Pre-push verification — 1 December 2026

The consumer's unreleased v2 compatibility profile now exercises seven finite
capabilities, including repeated-trial accounting, frequency-sensitive comparison
and private handoff admission/replay. Temporary synthetic evidence is removed on
success and failure. Fixtures are not model measurements, authenticated execution
or evidence of suitability for government deployment.

- Full producer checkout: **4,005 passed / 54 skipped / 15 warnings**.
- Full paired consumer checkout: **3,021 passed / 5 skipped / 16 warnings**.
- Consumer with the installed public producer: **2,875 passed / 147 skipped /
  16 warnings**. Its diagnostic correctly returns incompatible; skips do not
  establish support for the unreleased APIs.
- Extracted consumer source compatibility tests: **45 passed / 1 warning**.
  Regression checks cover temporary-file cleanup, type-sensitive references,
  tamper-blind verifiers, hidden opposing case changes and missing capabilities.
- The offline consumer package build, 24 exact browser archive inputs, installed
  browser check and installed portable-model/handoff check all passed. The latter
  also requires all seven installed producer capabilities, with model construction
  blocked during the compatibility check.
- Changed Python files passed Ruff and both diffs passed whitespace checks.

Logs and tested consumer artifacts: `/private/tmp/lure-push-check.NNPyLK`.
The installed check used the producer wheel already verified in the preceding
milestone. The tested consumer wheel SHA-256 is
`ace77713d3682e64228d69a1ea28bdaf56d0bc9295661cd6a1dd9ee110b855e2`.
This records local checks only, not remote CI, a public release or deployment.
The coordinated producer/consumer release gap remains unchanged.

## Operational repeated-trial partitions — 1 December 2026

Added an unreleased, explicitly declared partition of a repeated-trial study.
It preserves every case and slot, reports empty expected categories as
`no_records`, and keeps missing, invalid and unlisted attributes separate.
Membership comes from original JSONL fields, not dataclass defaults. Exact
source-bound replay is private and read-only; all existing v1 report bytes are
preserved for the recorded reference fixture.

The design follows the measurement motivation in the
[NIST Measure guidance](https://airc.nist.gov/airmf-resources/playbook/measure/),
not a NIST conformance claim. It does not authenticate labels or preregistration,
infer protected characteristics, establish fairness or significance, certify
representativeness, anonymize small groups, or establish deployment readiness.
The consumer documents the producer CLI; its browser and compatibility profile
have not gained slice-report support.

Verification:

- **57** new producer tests cover exact membership, missing raw fields versus
  loader defaults, empty groups/null rates, non-cancelling group counts, task
  polarity and threshold equality, strict controls and bindings, source changes,
  byte limits, no-overwrite/symlink handling, replay, failure-preserving CLI exits,
  packaged schema shapes, no model/network paths and the fixed synthetic demo.
- Independently enumerated every completion of each of the **25** two-slot
  patterns for a single group. Checked **50,000** observations across **100**
  trials and **32** declared categories, with every slot retained.
- The frozen v1 report reference was obtained from the preceding verified wheel:
  `0b08f2950c27420c5af66fa2677fbb62f118243873e9a033b2104a5d595a4593`.
  The extracted statistics helper reproduced those exact canonical bytes.
- Full producer checkout: **4,062 passed / 54 skipped / 15 warnings**.
  Full extracted producer source: **4,056 passed / 60 skipped / 15 warnings**.
- Full paired consumer checkout and extracted source each passed
  **3,021 / 5 skips / 16 warnings**. Extracted imports were confirmed to use
  both extracted packages.
- Both pinned offline package builds passed. The installed producer check ran
  outside the checkout with optional/model/provider libraries blocked; it
  exercised handoff-to-partition CLI replay, preserved coverage gaps, rejected
  changed report bytes and checked installed schemas.
- Installed consumer model/handoff and browser checks passed against the new
  producer wheel, as did **24** exact browser source-distribution input checks.
- The synthetic demo retained an 80% answered-only pooled rate alongside a 0%
  declared group, one empty expected group, missing metadata, an error and pending
  work. These are fixed fixtures, not model or language-performance measurements.
- Ruff, whitespace and both offline dependency-lock checks passed. An initial
  extracted-producer test invocation used the wrong working directory and lacked
  local-socket permissions (55 failures); its log is retained. The corrected run
  used the extracted project root and approved local-test permissions, without
  weakening tests or changing dependencies.

Artifacts and complete logs: `/private/tmp/lure-slices.GMELEu`.
Tested wheel SHA-256 values:

- Bench: `482c111643307968f9063d15585bc0bb8d876470695f9e4acf6b78a3ef1059a3`
- Scope: `3384a14ab6c339b530d0a9279771892218fc0e8c1b97f50bb287c06097ce72b5`

Existing warnings, optional tests and source-only capability skips remain
limitations. No paid inference, new dependency, public release, deployment or
push was performed for this milestone.

## Same-cohort operational group comparisons — 1 December 2026

Added unreleased comparison and exact replay of two operationally partitioned
trial studies. Both runs must bind the same dataset, task, threshold, trial
count and ordered partition declaration. Different detector names and contexts
remain permitted declarations, not proof of matched execution. No intersection,
group inference or automatic deployment decision is performed.

The report retains each group's baseline/candidate accounting, case-pattern
transitions, separate newly worsened/recovered cases, frequency-change directions
and class-conditional summaries. Empty, missing, invalid and unlisted groups
remain explicit. It excludes individual IDs/bodies and raw unlisted attribute
values, but is still private, potentially identifying evidence without suppression.
The design motivation is documented with
[Barocas et al.'s evaluation-design discussion](https://arxiv.org/abs/2103.06076);
this is not a claim to implement a statistical or fairness certification method.

Verification:

- **47** new tests cover non-cancelling changes despite a better pooled score and
  unchanged group average, exhaustive group-to-study count reconciliation,
  mismatched study controls and partitions, all seven raw source bindings,
  malformed grids, altered summaries, read-only replay, source changes, private
  create-only outputs, symlink rejection, byte limits, no model/network execution,
  CLI outcomes, schema shape, task polarity and reversed comparisons.
- Compared two **50,000-observation** grids with **100** trials and **32**
  declared groups; preserved every pending outcome and unresolved case direction.
- Full producer checkout: **4,109 passed / 54 skipped / 15 warnings**.
  Full extracted producer source: **4,103 passed / 60 skipped / 15 warnings**.
- Full paired consumer checkout and extracted source each passed
  **3,021 / 5 skips / 16 warnings**.
- Both hash-pinned offline package builds and installed checks passed. The
  installed producer check exercised the actual group-comparison CLI, preserved
  missing/empty coverage and case changes, reproduced the report and rejected
  altered bytes with optional model/provider imports blocked.
- The installed wheel reproduced the retained source demo exactly, preserving
  its `incomplete` state. Fixed scores show pooled answered-only accuracy rising
  from 25% to 75% while group A stays at 50% and retains a newly worsened case
  alongside a recovered case. Missing metadata, an expected empty group and
  pending slots remain visible. This is not a model-performance finding.
- Installed consumer portable-model/handoff and browser checks passed, together
  with **24** exact browser source-distribution input checks. The new comparison
  format is not browser-supported and is not covered by the seven-probe profile.
- Ruff, whitespace and both offline dependency-lock checks passed. The existing
  public producer/consumer release gap and default-branch dependency findings
  were not resolved or waived by this work.

Artifacts and full logs: `/private/tmp/lure-group-change.JjkUSC`.
Tested wheel SHA-256 values:

- Bench: `d5f233a7e60675b3133ed1feffe3e46212f011defcb8f3b02d523afcf6fb1345`
- Scope: `f5c6cc71cad2fc3674cf6a2e08dd95360982aa4d050960a96b79a71a3547a1f5`

No new dependencies, paid inference, remote mutation, release, deployment or push
was performed. Optional/source-only skips, warnings, local-platform coverage and
the need for independent review remain explicit limitations.

## Offline operational-group browser review — 1 December 2026

Added an unreleased single-study operational-group view to LureScope. Every
declared group and the missing/invalid/unlisted buckets remain visible, including
empty groups and nonresponses. Displayed group totals reconcile with the overall
study; the view does not recover membership, authenticate source hashes or
establish fairness. Status stays neutral and reported/unverified. Cross-run group
comparisons remain CLI-only, and the seven-probe compatibility profile is unchanged.

Verification before the requested branch push:

- Full producer checkout: **4,109 passed / 54 skipped / 15 warnings**.
- Full paired consumer checkout: **3,026 passed / 5 skipped / 16 warnings**.
- Consumer with the public producer dependency: **2,875 passed / 148 skipped /
  16 warnings**. Optional/source-only skips and the known release gap remain.
- **173** browser tests passed in both the checkout and extracted source archive.
  Checks include contradictory group accounting, safe text rendering, stale-view
  clearing, empty groups, false coverage claims and unauthenticated envelopes.
- **Five** producer/browser agreement tests passed in both checkout and extracted
  sources: exact demo-fixture reproduction, **1,875** finite two-case outcome
  grids, and a **50,000-observation / 100-trial / 32-declared-group** report.
- The maximum report exposed the previous 100,000-value parser ceiling. Its
  111,035 values fit the new finite 125,000-value budget; exact-limit and one-over
  tests pass. The 8 MiB byte limit, depth, strict Unicode, duplicate-key and safe
  numeric checks remain enforced. The initial failed run is retained.
- Both hash-pinned offline builds passed. The first consumer package check caught
  a missing synthetic fixture in the source manifest; adding its explicit include
  fixed the package, with **26** exact browser reproduction inputs verified.
- Isolated installed producer evaluation, consumer portable-model/handoff and
  browser checks passed outside the checkouts. No model-provider calls were made.
- Ruff, whitespace checks, content-bound script URL verification and both offline
  dependency-lock checks passed.

Artifacts and logs: `/private/tmp/lure-group-view.M0VrTR`.
Tested wheel SHA-256 values:

- Bench: `d5f233a7e60675b3133ed1feffe3e46212f011defcb8f3b02d523afcf6fb1345`
- Scope: `e434087403bddfadd57973cca6903a09e3f3ece754ccf79c5944623a53bae450`

This verification uses local macOS, Node/DOM tests and packaged-source checks,
not a new real-browser visual or assistive-technology audit. No accessibility
certification, independent external validation, release or hosted deployment is
claimed. Existing warnings, dependency advisories and public compatibility gaps
remain unresolved; pushing a feature branch does not clear them.

## Cross-run operational-group browser review — 1 December 2026

Added an unreleased view for `lurebench-trial-slice-comparison-v1`. Every group
and the whole-study total retain baseline/candidate coverage, correct/planned
rates, answered accuracy, errors, abstentions and pending work. Newly wrong and
removed-wrong cases remain separate. Removal need not mean a correct answer:
the candidate may abstain or error. Expanded tables retain all nine overlapping
pattern-change categories and all five within-case frequency directions with
expected-class counts.

The view checks bounded arithmetic, transition marginals, necessary pending
constraints, class totals and exhaustive group reconciliation. It does not prove
membership, authenticate hashes or execution, infer population performance,
select a winner or certify fairness/deployment safety. The design preserves the
fixed-benchmark versus generalization distinction described in
[NIST AI 800-3](https://www.nist.gov/publications/expanding-ai-evaluation-toolbox-statistical-models).
Semantic table headers/captions follow
[W3C guidance](https://www.w3.org/WAI/tutorials/tables/); no accessibility
conformance certification is claimed.

Verification:

- Full paired consumer checkout and extracted source: each **3,032 passed /
  5 skipped / 16 warnings**. Extracted imports were confirmed outside the checkouts.
- Public producer dependency: **2,875 passed / 149 skipped / 16 warnings**.
  The existing public-release compatibility gap remains explicit.
- **Six** producer/browser agreement tests cover exact demo-fixture reproduction,
  **2,500** finite two-run outcome configurations across class mixtures and both
  fraud/provenance tasks, plus two maximum **50,000-observation** grids with
  **100** trials and **32** declared groups. Missing, empty and pending cases stay
  visible; the finite generated cases are not independent real-world validation.
- **179** Node tests pass, including malformed/contradictory evidence, class and
  group reconciliation, impossible offsetting frequency directions, XSS-safe
  rendering, stale-table clearing and neutral unauthenticated envelopes.
- An isolated headless Chrome profile used the real file input at **1440px** and
  **390px** widths. All 7 overview rows, 63 pattern rows and 35 frequency rows
  rendered; scroll regions were focusable without page-width overflow. Invalid
  replacement input cleared prior rows. The page made seven local GET requests,
  no uploads, and raised no script exceptions. Both screenshots were inspected.
  This is not a screen-reader, cross-browser or complete accessibility audit.
- Hash-pinned offline package build and isolated installed model/browser checks
  passed, including the actual comparison fixture and tamper rejection. The
  source archive includes **28** exact browser reproduction inputs.
- Final copy explicitly distinguishes removed-wrong from correct answers.
  Browser tests and isolated Chrome were repeated after this wording refinement;
  the full-suite run above exercises the same comparison computation.
- Ruff, whitespace, content-bound script URLs and the offline consumer lock
  passed. Producer runtime/schema code is unchanged in this milestone; its guide
  now points to the unreleased consumer view. The prior producer test/build
  record remains separate, not a claim to rerun its full suite here.

Artifacts, screenshots and complete logs:
`/private/tmp/lure-group-review.AR2XHc`. An initial generated-test setup passed
a tuple where the producer requires a JSON-style list; the test setup was fixed,
not the producer contract. No new dependencies, paid inference, remote mutation,
push, public release or hosted deployment were performed. Existing warnings,
dependency findings, public compatibility gaps and independent-review needs remain.

## Explicit pip security constraints and push verification — 1 December 2026

Packaged opt-in pip constraint files mirror the reviewed uv security floors
without adding core dependencies. Tests reject below-floor direct/transitive
requirements, accept the floor, and confirm constraints do not install
unrequested packages. Synthetic wheels are resolved only with offline dry runs
using the approved local pip 26.1.2 interpreter; they are never installed.

- Full Bench checkout: **4,116 passed / 54 skipped / 15 warnings**.
- Full paired Scope checkout: **3,035 passed / 5 skipped / 16 warnings**.
- Focused dependency/pip checks: **13** Bench and **9** Scope tests passed.
- All **179** browser tests passed again before the requested push.
- Both pinned offline builds passed; exact constraint-file bytes were confirmed
  in both wheels and source archives. Both offline locks, Ruff, whitespace and
  workbench asset stamps passed. No dependency versions were changed.
- Fresh retained GitHub alerts and exact read-only replay showed **18/19**
  Bench rows and **44/44** Scope rows outside their supplied affected ranges.
  Accelerate 1.14.0 remains affected with no reported patched release. Bench's
  replay exit 1 preserves that finding; it is not a replay failure.
- Alert snapshots remain private under
  `/private/tmp/lure-dependency-review.Ow1DTS`, alongside complete test logs.
  No alert was dismissed; branch changes do not close default-branch alerts.

Constraints require explicit pip selection, are not complete locks or build
constraints, and do not guarantee installed-environment safety. Optional
pip-oracle tests skip unless `LURE_PIP_PYTHON` is set; it was explicitly set in
the runs above. Existing warnings, optional skips and release gaps remain.
No public package release, deployment or default-branch merge was performed.

## Private operational-group reviewer bundles

The unreleased exporter now retains the seven exact comparison inputs and supplied
report under fixed names, with a deterministic manifest and explicit acknowledgement
that raw labeled source is included. The verifier reconstructs from the relocated
bundle alone. It never follows manifest-supplied paths or executes bundled code.
Read-only replay is consistency evidence, not authentication, model execution,
anonymization or a performance/deployment pass.

- Initial full checkout verification: **4,151 passed / 54 skipped / 15 warnings**.
- Initial full source-archive verification outside the checkout:
  **4,145 passed / 60 skipped / 15 warnings**. The six extra skips are corpus-file
  checks whose gitignored data exists locally but is absent from the distribution;
  no private/full corpus was added to the package to change those skips.
- All **34** focused bundle checks passed from the source archive. A separate
  archive run of the six explicit pip-policy tests also passed.
- Paired LureScope checkout: **3,063 passed / 10 skipped / 16 warnings**;
  all **179** browser tests passed. Optional visualization coverage was not enabled.
- Both hash-pinned builds and their artifact gates passed. Installed LureBench
  checks ran outside the checkout with optional imports blocked; installed Scope
  checks passed against the same producer wheel with model frameworks blocked.
  The current Scope wheel payload exactly matched the earlier installed-tested
  wheel; only accompanying documentation changed in this producer milestone.
- The packaged synthetic tutorial produced a nine-file bundle with
  `matches_replay: true` and `study_state: incomplete`, preserving the distinction
  between reproducibility and successful execution. No provider calls were made.
- Lint, whitespace, both offline lock checks and static-asset stamps passed.
  Evidence and artifacts remain under `/private/tmp/lure-private-review.mSp7N8`.

The bundle includes raw bodies, labels, identifiers and metadata. It requires
approved private recipients/transport and is not the label-withheld supplier
handoff. A consistently rewritten set of sources and reports can pass replay;
independent provenance, custody, methodology and disclosure review remain necessary.
These checks do not resolve the Accelerate advisory or the public producer/consumer
release gap. No push, release, deployment or claim of independent field adoption
was performed by this milestone.

Parallel code review found and corrected the empty-result boundary: an empty report
or manifest now returns mismatch exit 1, matching the documented contract, while
empty source inputs, unsafe permissions and size violations still reject with 2.
Eighteen additional regression cases cover that distinction, read-only behavior,
invalid UTF-8 and refusal to export an empty report. The initial counts above
precede this small correction; follow-up evidence is retained in the same private
verification directory. Initial installed checks also passed on Python 3.11 and
3.12, in addition to the original Python 3.13 run.

Follow-up after integration: **4,169 passed / 54 skipped / 15 warnings** in the
full source suite, **52 focused tests passed** from the rebuilt source archive,
and the final installed producer checks passed on Python **3.11.15, 3.12.13 and
3.13.15**. The consumer's **77** focused compatibility tests passed against the
corrected producer. Final artifacts are retained in `bench-final-dist` under the
private verification directory; no release or push was performed.

## Reference-label sensitivity — 11 December 2026

Ten coordinated workstreams implemented private two-reviewer evidence, a pure
finite-bound calculator, source-bound comparison/replay, independent numerical
oracles, a synthetic reversal demo, structural schemas, distribution checks,
documentation and an independent LureScope consumer. One reference is shared
across both systems and every trial of each case. All ambiguous/unreviewed cases
and nonresponses remain present; neither stored labels nor scores are changed.

- Final stable full producer suite: **5,309 passed / 54 skipped / 15 warnings**,
  including explicit pinned pip-policy checks. The new feature accounts for
  **1,140** tests, including **566** structural/distribution cases. An earlier
  in-flight run caught an overly specific build-metadata quote check; both valid
  quote styles are now accepted without weakening the development-only dependency
  requirement. The final whole-suite result above is after all agent edits.
- Independent enumeration covers **9,525** small grids/cohorts. This is finite
  arithmetic verification, not empirical model validation or statistical power.
- Integration aligned evidence schema and loader rejection of C1 controls;
  regressions cover all 32 controls in IDs, reviewer slots and rubric identifiers.
- Paired consumer full suite: **4,513 passed / 10 skipped / 16 warnings**.
  Its **1,450** new independent validation/routing tests also passed from its
  built source archive. Optional visualization checks were not enabled.
- Both packages passed hash-pinned builds and artifact gates. Installed producer
  checks passed on Python **3.11.15** with site packages and optional imports
  disabled. Installed paired consumer checks passed on Python **3.12.13** with
  model frameworks blocked. Its new CLI also inspected the generated demo on
  Python 3.11 without site packages or importing the producer.
- The five-case synthetic demo retains source replay and shows an apparent
  80% to 100% accuracy increase whose correct-count difference can reverse from
  +2 to -2 under an allowed disputed reference. These are fixed fixture scores,
  not measured model performance. No provider was called.
- Both offline dependency-lock checks, Ruff and whitespace checks passed.
  Private logs, artifacts and synthetic inputs are retained under
  `/private/tmp/lure-label-verification.z3hZxB` (temporary, not a public archive).

Report inspection is not source authentication. These are sensitivity envelopes,
not confidence intervals, an adjudication process or a deployment decision.
The existing nine-probe compatibility gate and nine-file operational review
bundle remain separate; public PyPI 0.11.0 is unchanged. The unresolved dependency
finding and independent external-validation/release requirements remain. No push,
release, actual-message processing or paid inference occurred in this milestone.

## Conditional reference-rate sensitivity — 12 December 2026

The separate rate extension optimizes each signed count difference and its
shared reference-class denominator together. It retains class absence as
undefined, no-decisions (including pending work), exact unreduced fractions and
the complete v1 source-bound count report. A sorted-prefix proof covers each
fixed cardinality, and integer comparisons select global extrema with canonical
smallest-denominator ties. This is finite sensitivity, not sampling inference.

- Full stable producer suite: **6,376 passed / 54 skipped / 15 warnings**.
  The explicit pinned pip-policy checks were enabled. No new runtime dependency
  or dependency-version change was introduced.
- The **1,067** new producer tests also passed from the extracted source archive,
  including **359** oracle/admission tests, **164** source/replay/CLI tests,
  **32** demo tests and **512** structural/distribution checks.
- The oracle enumerates **26,400** small-cohort inputs using literal shared
  references and completed outcome worlds, not the producer's prefix formula.
  Separate limit checks exercise 10,000 cases and 50,000 scheduled slots.
- Full paired consumer suite: **5,851 passed / 10 skipped / 16 warnings**;
  its **1,338** new independent consumer tests also passed from its source
  archive. Optional visualization tests were not enabled in this environment.
- Both hash-pinned builds and source/wheel artifact gates passed. Outside the
  checkout, installed producer checks passed on Python **3.11.15** with site
  packages and optional imports disabled; paired installed consumer checks passed
  on Python **3.12.13** with model frameworks blocked. The consumer rate CLI also
  ran on Python 3.11 without site packages or importing LureBench.
- The private four-case demo reproduced exactly and was independently inspected.
  Its false-positive response difference ranges from -3/4 to 1/4; combining
  independent count and denominator extrema would falsely suggest -3/2.
  Separate constructed examples retain sometimes/always-absent classes. No
  supplied outcome or label was changed, and no model/provider was called.
- Both offline dependency-lock checks, Ruff and whitespace checks passed.
  Artifacts, logs and synthetic inputs remain private under
  `/private/tmp/lure-rate-verification.Xn7fP7` (temporary storage).

Scheduled-slot rates are not answered-only confusion-matrix rates when there
are nonresponses. Metric/class/completion endpoints are marginal, not joint
claims. Neither source replay nor inspection establishes reviewer truth, actual
execution, staffing costs, external effectiveness or deployment approval.
The old count formats, nine-file review bundle, nine-probe compatibility gate
and public 0.11.0 packages are unchanged. Earlier dependency findings and the
coordinated-release/external-pilot requirements remain separate. Nothing was
pushed, released or deployed.

## Paired private browser review

The companion browser now independently inspects reference-count and conditional
reference-rate reports. This producer change documents the paired workflow;
producer runtime code, report formats and source-replay semantics are unchanged.

- Full producer suite: **6,380 passed / 54 skipped / 15 warnings**, with the
  explicit pinned pip-policy checks enabled.
- Paired consumer suite: **5,900 passed / 10 skipped / 16 warnings**; all
  **220 browser tests** passed. Independent browser oracles enumerate 200 small
  cohorts; this is arithmetic verification, not measured detector effectiveness.
- Both hash-pinned builds and artifact gates passed. Installed consumer browser
  and model-blocked checks passed outside the checkout. From the consumer source
  archive, **56 focused Python tests** and **55 focused Node tests** passed.
- Changed files matched the tested source archives byte-for-byte before this
  verification record was added. Logs and artifacts are private temporary files
  under `/private/tmp/lure-browser-labels.FixL5V`, not a public evidence archive.

Browser inspection retains the smaller 8 MiB / depth-64 / 125,000-value budget,
unverified status, undefined classes and marginal-bound limitations. Use the CLI
for reports beyond browser limits and replay all six original sources separately.
No provider call, public package release, external pilot or deployment approval
is established by these checks. Earlier dependency findings remain separate.

## Private reference-label review and independently checked delivery

- Full producer suite with pinned pip-policy checks: **6,657 passed, 54 skipped,
  15 warnings**. The operational-group regression reproduced a successful export
  of a substituted, internally consistent study before the fix. Publication now
  requires the verified manifest to match the original capture in both exporters.
- Hash-pinned builds, artifact gates and the installed panel check passed. From
  the extracted producer source archive, **331 tests** covering both private
  review workflows, distribution and documentation passed. All 21 changed files
  matched the tested source archive before this verification record was added.
- With the two locally built wheels outside either checkout, synthetic sensitivity,
  rates and operational-group deliveries passed independent CLI byte checks, source
  replay and a second comparison with the export digest. An alternative rates
  study passed its own replay but failed against the first study's protected pin.
  A wrong kind and incorrect pins were also rejected.

These results apply to the paired local builds. They establish neither origin
authentication nor reviewer independence, and do not describe a public release.

## Dependency profiles and installed wheel comparison

- The complete checkout tests at the end of the dependency and wheel work
  passed: **6,893 passed, 54 skipped, 15 warnings**. Both explicit pip and real uv
  profile checks were enabled. The synthetic CPU forward pass with the locked
  Transformers 5.25.0 used no downloaded model or upstream detector.
- From the extracted source distribution **344 focused tests passed on each
  of Python 3.11, 3.12 and 3.13**. This included real pip inspection of synthetic
  metadata, the locked profile, wheel corruption cases and CLI checks. All
  26 changed files matched the archive before this verification record and
  subsequent reviewer-assignment changes.
- Hash-pinned builds and artifact gates passed. Independent installed checks
  matched 340 expected files against the local build digest, rejected a wrong
  digest before accessing the installation and detected an earlier build
  with the same version. The installed dependency-free panel check passed
  outside the checkout. Local build records are not independent approvals.
- The retained 49-alert comparison and all eleven tested selections replayed.
  Separate runtime and build audits replayed against source. The runtime
  audit still reports **Accelerate**; see the [dependency review](DEPENDENCY_SECURITY.md)
  for scope, installation drift and the limitations of these measurements.

No GitHub alert was dismissed, no hosted CI result is inferred from local checks,
and no release, public evidence archive or production deployment was made.

## Separate private reviewer assignments — 25 December 2026

- Full checkout suite with explicit installer and profile checks: **6,954
  passed, 54 skipped, 15 warnings**. The maximum-cohort test round-tripped
  10,000 records with multibyte identifiers.
- The hash-pinned build passed. All 39 changed files matched the source
  distribution before this entry; 63 focused tests passed from that archive.
  All 343 checked installed files matched the wheel. The installed panel
  check passed without optional model dependencies.
- Two terminal sessions reviewed five synthetic library notices, including
  a save and resume. Merge and replay preserved one fraud agreement, two
  disagreements, one uncertain case and one unfinished case. Replay also
  matched with the installed producer. These scripted choices test accounting,
  not reviewer independence, identity or classifier quality.

## Fixed-population audit — 25 December 2026

- The [finite audit](FINITE_AUDIT.md) changes passed the full local checkout
  suite: **7,068 passed, 54 skipped, 15 warnings**, plus 25 passing subtests.
  Both installer and profile checks were enabled. The CLI and statistics
  tests from the source archive passed on Python 3.11, 3.12 and 3.13 (114
  tests plus 25 subtests on each); adding the documentation checks gave 116
  passing tests on the checkout's Python 3.13 environment.
- Exact enumeration checked each sample size and event count through
  population nine at seven confidence levels, including equality at the
  cutoff. Independent checks of the two adjacent totals agreed with SciPy
  on 800 synthetic cases. The 1,000-unit example first excludes 11 events
  at 238 clear reviews, not 237. One unresolved review raises the bound to 17.
- Hash-pinned builds and package gates passed. Before this verification entry,
  all 13 changed files matched the source archive and 344 installed files
  matched the built wheel. The installed commands ran without optional model
  dependencies. On Python 3.11, the installed LureScope check independently
  confirmed 2,500 synthetic endpoints and rejected 5,000 neighboring totals.
  Each planned clean sample also met the target at its minimum size.

These are software checks on synthetic counts, not evidence that a particular
operational frame, randomization or review process is valid. The new API is
not present in the public 0.11.0 producer.

## Simultaneous audits and review allocation — 25–26 December 2026

- The [family audit](AUDIT_FAMILY.md) checkout passed 7,220 tests and 51
  subtests. After adding [workload allocation](AUDIT_ALLOCATION.md) the full
  run passed **7,273 tests and 72 subtests**, with 54 skips and 15 warnings.
  Installer and profile checks were enabled. Extracted source tests for
  finite audits, simultaneous limits, allocation and documentation passed
  on Python 3.11, 3.12 and 3.13 (321 tests and 72 subtests on each).
- Exact small-frame checks included dependent draws across sites. Enumerating
  3,600 allowed sample vectors for the 100/900 two-office example confirmed
  the 84-review optimum at reserve zero and 129 at reserve one. At reserve
  two, none of 3,471 admissible vectors met the target. These are conditional
  projections, not observed workload reductions or operational guarantees.
- Hash-pinned builds and installed smoke checks passed. Before this entry,
  21 changed files matched the final source archive, and all 346 installed
  files checked against the producer wheel matched. The [pair rehearsal](CANDIDATE_PAIR.md)
  correctly distinguished the reviewed local candidate from the locked
  public wheel even though both carried version 0.11.0. No release occurred.

## Referral bounds with partial adjudication — 26 December 2026

- After [routing bounds](ROUTING_BOUNDS.md), the full local run passed
  **7,325 tests and 105 subtests**, with 54 skips and 15 warnings. The
  focused extracted-source run passed 373 tests and 105 subtests.
- Exhaustive small-frame tests checked count and rate endpoints across
  2,600 configurations, including absent classes. Separate checks through
  non-referral population six enumerated samples and incomplete decisions
  to test joint coverage under accurate final labels.
- Before this entry, all 27 changed files matched the source distribution.
  The pinned build passed; the installed CLI checks passed and 347 files
  matched the wheel. This tests conditional arithmetic, not ascertainment
  of fraud or the real-world impact of a referral.

## Offline worksheet cross-check

- At the referral worksheet checkpoint the full producer run passed
  7,327 tests and 105 subtests with 54 skips and 15 warnings. An independent
  integer calculation checked the 900-case sample example, the distinction
  between unresolved and confirmed, and false positive denominators.
- Before this entry, 28 changed files matched the source archive and 347
  installed files matched the wheel. Extracted-source checks passed 375
  tests and 105 subtests. The candidate pair passed the compatibility probe
  on Python 3.11–3.13, but the public-wheel lock still differed as expected.

## Paired referral changes

- The [paired comparison](REFERRAL_SHIFT.md) was checked by subset
  enumeration, including missingness and dependent samples. The CLI example
  produced 2–82 additional fraud referrals and zero net volume change for
  synthetic counts; this is not an observed improvement in a detector.
- Before this entry all 32 changed files matched the source distribution,
  348 installed files matched the wheel and the installed checks passed.
  The extracted run passed 492 tests and 105 subtests.

## Paired review planning

- The [width planner](REFERRAL_SHIFT.md) matched the existing integer
  upper limit at 80,850 endpoints for nonempty samples through population
  44 at five confidence levels. Under the four-tail design at 95%, the
  worst width for 69 changed cases and no missing reviews rises from 14
  at quota 43 to 15 at quota 44. The search does not assume monotonicity.
- At this checkpoint 7,493 tests and 123 subtests passed with 54 skips
  and 15 warnings. The extracted source passed 541 tests and 123 subtests.
  Before this entry all 37 changed files matched the archive and 350
  installed files matched the wheel. The installed smoke passed.

## Searchable command guide

- At the first guide checkpoint 7,540 tests and 128 subtests passed with
  54 skips and 15 warnings. After expanding searches, the pinned archive
  included all 41 local changes at build time, 352 installed files matched
  the wheel and the installed checks passed. Extracted sources passed 588
  focused tests and 128 subtests.
- The index covers all 148 current top-level commands from parser
  registration. This tests discovery, not the behavior of every command.

## Review timing, capacity and continuity

- Synthetic [delay](REVIEW_DELAY.md) histories were checked against
  explicit assignments. The [planner](REVIEW_PLAN.md) was checked against
  minimum-cost enumeration, including cases that require early standby.
- An independent slot-matching oracle checked the [outage limits](REVIEW_CONTINUITY.md)
  across 2,060 scenarios. A paired check compared both modes with LureScope
  replays over 3,265 interruption windows in a 200-scenario sample.
  These are fixed unit-work scenarios, not field performance estimates.
- The local wheel passed installed checks, including the planner and
  interruption limits. Pinned dependency profile tests passed (8 tests).
  A small synthetic CPU model exercised loading without Accelerate. No
  production checkpoint or fraud accuracy was evaluated in that check.

## Unexpected arrivals and open-at-start audits

- A FIFO oracle covered 8,191 small and seeded
  [headroom](REVIEW_HEADROOM.md) scenarios including split arrivals.
  The [fixed reservation](REVIEW_RESERVE.md) oracle checked 24,564
  exhaustive combinations. These models differ in when standby can
  start and whether a slot is paid for even if unused.
- A separate paired run exercised 2,200 timelines (699,654 periods).
  LureScope accepted 5,373 optimal plans and 2,200 capacity shortfalls,
  including 1,416 plans with overlapping deadline windows but disjoint
  paid intervals. No staff identities or service data were used.
- The [opening inventory](REVIEW_WINDOW.md) oracle checked 31,959
  distinct histories representing 153,018 labeled assignments.
  [Rollover](REVIEW_ROLLOVER.md) checks covered 34,577 feasible pairs
  and 4,583 impossible pairs, including 1,252 with matching boundary
  totals. This checks logical consistency, not source completeness.

## Payment referral comparisons

- The [aggregate comparison](PAYMENT_EXPOSURE.md) was checked against
  assignments on individual synthetic payments across 27 single-payment
  states and all 729 ordered pairs. Tests retain unchanged decisions,
  unresolved labels and both directions of change.
- For the conditional count comparison a separate oracle varied
  integer amounts as well as outcomes, including all 351 unordered
  pairs of distinct states in small portfolios. The payment tests
  passed with warnings treated as errors (589 tests). These are
  mathematical and implementation checks, not estimates of losses.

## Remaining external work

Independent external pilot validation and coordinated producer/consumer release
review remain separate requirements, not outcomes of this local milestone.
