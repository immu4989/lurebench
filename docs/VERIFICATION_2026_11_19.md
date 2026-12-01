# Evaluation evidence reliability — local verification, 19 November 2026

Unreleased source-branch work. The [leakage audit](LEAKAGE_AUDIT.md) remains a
lexical and declared-lineage check, not proof of hidden training-data exclusion,
semantic novelty, or suitability for government deployment.

## Implemented

### Generated-input reference follow-up

Six separately enabled Hypothesis 6.170.15 properties pass for generated strict
JSON, independent tree-node budgets and cache mutation/flush/restart histories.
The same six pass from the source archive. Ordinary suite: **3,128 passed /
51 skipped / 15 warnings**; archive: **3,122 / 57 / 15**. Two extra module skips
are the intentionally optional generated checks, not failures hidden from CI.
Package gates pass **211/627** producer wheel/source inputs.

The paired consumer's generated tests exposed malformed HTML/address-header
failures. Its fixed regressions pass **2,282 / 2 / 16** in checkout and archive;
locked consumer **2,222 / 62 / 16**. Eight optional generated properties pass in
both source forms. Consumer package checks pass **183/554/20** inputs. Installed
producer, pilot and auth/HTML/telemetry checks pass. No real mail, provider calls,
remote CI or exhaustive-fuzzing claim is involved. See
[generated-input boundaries](GENERATED_INPUT_TESTS.md). Record edits follow builds.

### Portable installed core and Unicode follow-up

A new isolated-wheel probe reproduced accepted unpaired Unicode surrogates in
the producer parser; eight regression failures also exposed duplicate-key name
disclosure. The parser now rejects those strings and redacts field names; three
positive cases preserve valid surrogate pairs and unnormalized Unicode. Twenty-four
portable-driver contract cases per repository cover isolation, origin checks,
failure retention, external-work guards and the explicit OS/Python matrix.

Full checkout: **3,128 passed / 49 skipped / 15 warnings**; source archive:
**3,122 / 55 / 15**. Paired consumer checkout/archive: **2,266 passed / 16 warnings**;
locked consumer: **2,206 / 60 / 16**. Package checks pass **211/624** producer
wheel/source and **183/551/20** consumer wheel/source/browser inputs. Both fresh
portable drivers pass on macOS arm64 (producer Python 3.13.15, consumer 3.12.13),
with no site packages or model calls. Installed producer, paired pilot and
auth/telemetry checks also pass. Remote Linux/Windows jobs are configured but
not executed here; no full-platform or Windows ACL guarantee is claimed.
See [portable scope](PORTABLE_CORE.md). Record edits follow these local builds.

### Exact dependency-audit coverage follow-up

Three failing regressions showed that omitted packages, changed versions and
unrelated replacements could previously be reported as a clean scan. The audit
now retains a hashed, PyPA-marker-selected inventory and reconciles every selected
name/version with the advisory report. Sixty additional offline cases per repo
cover parser boundaries, environment selection, incomplete reports and orchestration.
Live macOS checks matched **89/89** producer and **53/53** consumer dependencies,
with no skips or mismatches. The producer still correctly fails on the unpatched
optional Accelerate advisory; the consumer had no known findings in that inventory.

Full checkout: **3,093 passed / 49 skipped / 15 warnings**; extracted source:
**3,087 / 55 / 15**. Paired consumer checkout/archive: **2,242 passed / 16 warnings**;
its public-locked path: **2,182 passed / 60 skipped / 16 warnings**. Exact-input
gates pass **211/619** producer wheel/source and **183/546/20** consumer
wheel/source/browser inputs. Installed producer stdlib, consumer auth/telemetry
and paired pilot checks pass. These are local checks, not remote CI, a complete
SBOM, dependency reachability analysis, or release approval. Record edits follow
the builds. See [audit boundaries](DEPENDENCY_AUDIT.md).

### Label-withheld handoff follow-up

The offline [handoff workflow](LABEL_WITHHELD_HANDOFF.md) adds 70 cases covering
field separation, independent HMAC identity reproduction, fresh exports, Unicode,
exact source/response bindings, private permissions, strict complete score joins,
abstentions, conflicting duplicate-text outcomes, interrupted publication,
non-overwrite, redacted CLI failures and read-only replay. Three additional wheel
contract cases require each new schema to be present and byte-exact.

Full checkout: **3,033 passed / 49 skipped / 15 warnings**. Extracted source:
**3,027 passed / 55 skipped / 15 warnings**; the six additional skips remain the
existing checkout-data-dependent cases. Reviewed packaging gates verify **211**
wheel inputs and **617** source reproduction inputs. An initial wheel check
caught missing schema inclusion; explicit package mappings were fixed and rebuilt
before those gates passed. The installed standard-library-only smoke exercises
preparation, retained reconstruction, rejoining, read-only verification and schema
presence with model/provider imports forbidden. The synthetic demo reproduces
two artificial 0.5 scores without a model or accuracy claim.

Paired consumer checkpoint: **2,182 passed**, plus **113** browser cases. Installed
consumer auth/telemetry and offline pilot/capability checks pass with the reviewed
paired wheels. Current public dependency compatibility and the unpatched optional
Accelerate advisory remain separate unresolved release requirements. These are
local source results, not released package behavior; this record follows builds.

### Earlier intake and leakage work

- Bound total records/text, retained shingles, index-posting visits, comparisons,
  cumulative set work, and findings. Limits apply across all split boundaries.
- Share the lexical work budget with core-v2 clustering; preserve v1 assignments
  and existing within-limit similarity semantics.
- Bound CLI file/record/combined input sizes before expensive analysis. Stop
  without a partial result or silent sampling when a limit is exceeded.
- Create new mode-0600 `--out` reports, refuse overwrite, and handle missing files
  without exposing source paths in error messages.
- Extend the installed standard-library smoke check with exhaustion, full-result,
  and overwrite regressions.

Twelve regressions failed against the previous implementation: eight budget
stops, comparison admission, private output, overwrite refusal, and suppression
of an exhausted CLI report. Thirty new parameterized cases now also cover
shared clustering budgets, exact limit boundaries, repeated postings, input
preflight, missing/oversized input, and independent algorithm references.

Rolling shingles were compared with a separate list-based implementation across
400 deterministic Unicode/punctuation inputs and all sizes 1–20. Jaccard matched
an explicit union-set reference. The existing exhaustive pair tests continue to
cover zero/positive thresholds and empty/short texts. These are synthetic software
checks, not model performance measurements or a scalability benchmark.

## Receipt consistency and portable conformance

Twenty-three failing regressions exposed population/routing contradictions,
boolean resilience rates, slice overcounts, contradictory gate summaries,
uncontrolled malformed-enum/numeric errors and private field-name disclosure.
The shared verifier now rejects those inputs. Additional cases preserve feasible
partial labeling, overlapping evidence-code slices, and legitimate nonpassing
gates, and reject a boolean pooled routing rate: 32 new parameterized cases.

Conformance suite **1.1.0** contains 33 cases (7 accept, 26 reject). The original
twelve vector bytes are unchanged; a regression pins the historical 1.0.0 manifest
digest and reproduces its report. Another test rebuilds all generated files and
compares bytes. All positive vectors also validate against the published schemas.
Installed-wheel verification now runs the full suite without optional dependencies;
the wheel gate checks exact LureEval schema/vector bytes as well as Python sources.

## Verification so far

### Numerical reference follow-up

An independent comparison exposed cancellation in nonzero-event bounds at tiny
confidence levels: for example, 9,999 events in 10,000 trials at confidence
`1e-20` previously returned roughly `5.4e-20` instead of `0.9954`. Direct/log
survival inversion fixes that case. Forty-seven additional producer cases cover
strict inputs, survival endpoints, Decimal sums/inversion, SciPy comparisons,
policy admission and zero-event planning underflow/overflow. At a large-sample
reference discrepancy, a separate 90-digit closed-polynomial calculation agrees
with the project result; extreme reference-solver failures are not treated as
ground truth. See [numerical scope](RISK_CONTROL.md#numerical-validation-and-extreme-probabilities).

Latest full producer checkout: **2,960 passed / 49 skipped**, with 15 existing
warnings; extracted source: **2,954 / 55**. The paired consumer checkout and
extracted source each pass **1,975** tests, including three new consumer guards.
Exact-input packaging checks remain **207/610** producer wheel/source and
**177/528/20** consumer wheel/source/browser. Both installed producer and pilot
checks pass; the producer smoke now explicitly forbids SciPy and verifies tiny
and subnormal quantiles. No new runtime dependency or paid request is involved.
These are local results, not remote CI or published artifacts. Verification-record
updates after the builds are documentation-only.

### Repeated-trial follow-up

The [finite-grid trial workflow](REPEATED_TRIALS.md) adds 75 tests, including an
independent exhaustive completion oracle over correct/wrong/abstained/error/pending
patterns, source binding, full coverage, privacy, resource limits and CLI replay.
Three producer-only schema contracts are checked for missing/stale bytes. Nine
non-applicable parameter combinations that returned without assertions were
removed rather than counted as extra coverage.

Latest full producer checkout: **2,913 passed / 49 skipped**, with 15 existing
warnings. The three optional Inspect reference cases pass separately with network
connection entry points blocked. Extracted source: **2,907 passed / 55 skipped**
(six extra unbundled-data skips), plus the same three reference cases. Imports
were checked against extracted paths. The paired Scope checkout and archive each
pass **1,972** tests; the browser checkpoint remains **113**.

Fresh artifacts pass **207/610** producer wheel/source input checks and
**177/528/20** consumer wheel/source/browser checks. Installed producer tests cover
trial preparation, error/abstention/flip accounting, exact replay, tampered counts,
missing slots and packaged schemas with optional imports forbidden. The installed
paired pilot check also passes. Verification-record edits after these builds are
documentation-only. These are local results, not released versions or remote CI.

### Earlier checkpoints

Python 3.13 full checkout: **2,721 passed / 46 skipped**, with 15 existing warnings.
The paired LureScope full dev/viz
checkout passed **1,930** tests; its browser suite passed **113**. Repeated runs,
vector cases and packaging checks are not added to test totals.

Rebuilt combined packages passed byte-content gates: **201** wheel sources and
**590** source-archive inputs. The extracted producer suite passed **2,715 / 52**
passes/skips; six extra skips concern unbundled data. The installed standard-library
check passed with optional imports forbidden, including bounded audit,
complete-result/overwrite cases and all 33 semantic conformance vectors. The
paired consumer archive passed **1,930** tests, with 177 wheel/524 source/20 browser
byte-content checks. Its installed pilot/gate, model/proof, authentication/upload
and browser checks also passed. Documentation-only verification-record updates
followed the source-archive runs. No provider requests, downloads of models, private-data
uploads, pushes, releases, or remote CI claims are involved.

Logs and local artifacts: `/private/tmp/lure-agency-20261119.yjEY19`.
The subsequent [Inspect probability bridge](INSPECT_BRIDGE.md) passes **95**
ordinary profile/replay cases plus **3** separate pinned-SDK reference cases.
The reference SDK reads/regenerates the synthetic fixture and produces a real
offline no-model run consumed by the bridge. Its single-epoch identity-copy
format was verified against raw samples rather than assumed to be absent.
Wheel-contract coverage checks the new declaration schema. A later review removes
non-applicable parameter combinations that previously returned without assertions;
historical full-suite counts below are the actual pytest counts at those checkpoints.

The full producer checkout now passes **2,841 tests / 49 skips**; the three
reference cases skip in the dependency-free environment and pass separately.
The extracted source passes **2,835 / 55**, plus the three reference cases in its
separate SDK environment. Source import origins were checked. Fresh artifacts
passed **203** wheel / **603** source exact-input checks. Installed standard-library
conversion, verification, import and rejection passed without Inspect or other
optional imports. Paired Scope remains **1,972** passes in checkout and extracted
source, with **177/528/20** wheel/source/browser input checks; browser suite **113**.
Documentation-only verification-record edits follow these builds. No remote CI
execution, release or real-model accuracy result is claimed.

The dependency-audit follow-up adds 23 offline contract tests per repository:
the full checkouts now pass **2,744 Bench / 1,972 Scope** tests, with **113**
browser tests (4,829 distinct passes). Existing warnings/skips are unchanged.
The live public-advisory check correctly failed on one unpatched optional
Accelerate finding; Scope returned no known findings in its checked environment.
See [dependency audit scope and limits](DEPENDENCY_AUDIT.md). This follow-up's
remote CI execution is not claimed.
The limits are not OS-enforced memory/time bounds; input metadata, earlier
core-v2 intake stages, concurrent callers and trusted directory assumptions
remain outside the lexical-budget claim. Independent operational pilots and
external methodology/security review remain necessary.
