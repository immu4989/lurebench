# Changelog

## Unreleased

- [`pilot-review`](docs/PILOT_REVIEW.md) replays a pinned private file
  exported with `pilot-replication --review-out`. Reviewers need no per-slot
  filenames, original working directory or network connection. Optionally
  [check an independent intake register](docs/PILOT_INTAKE.md) to detect a
  return that never made it into an otherwise consistent handoff.

- [`pilot-comparison`](docs/PILOT_COMPARISON.md) compares verification and
  deadline outcomes across two explicitly matched rosters. Each arm keeps
  every assigned slot. Shared verified manifests are rejected.

- [`pilot-replication`](docs/PILOT_REPLICATION.md) summarizes a preassigned
  roster of synthetic pilot attempts and replays the exact summary. Missing
  reports and unknown times widen the bounds instead of disappearing.
  Optional `--followup-out` and `--verify-followup` reconcile those two
  groups by slot without adding slot numbers to the aggregate.
  Use `--cutoff` and `--supplement` to show what late evidence resolved
  while retaining the original report and rejecting substitutions.

- [`payment-exposure --missed-change K --include-burden`](docs/PAYMENT_BURDEN.md)
  bounds changes in legitimate referral count and associated face value
  for a given change in missed fraud. Default reports remain unchanged.

- [`payment-followup`](docs/PAYMENT_FOLLOWUP.md) checks whether the
  planned reviews narrowed uncertainty, separating partial responses
  from complete and unchanged records.

- [Check a payment review budget](docs/PAYMENT_REVIEW.md) with
  `payment-exposure --review-budget K`. Grouped totals give exact count
  reductions and sharp bounds on the best face-value reduction.

- The offline dependency reviewer now accepts `--inspect` with
  [`--check-closure`](docs/DEPENDENCY_CLOSURE.md) to check transitive
  requirements, extras and Python compatibility. The default installed
  report stays at v2; use the flag to write or replay v3.

- `payment-exposure` bounds changes in missed fraud and benign referrals
  by both payment count and USD face value. It uses aggregate cells and
  preserves shared, unresolved labels and unknown decisions. Use
  `--missed-change K` for the possible face values at one net miss count.

- `review-rollover` checks whether adjacent aggregate reports can
  describe one queue and bounds joint timeliness including early closures.

- `review-delay` accepts opening overdue counts and remaining deadlines.
  It bounds inherited and total overdue work separately from the target.

- `reserve-review` finds a minimum advance reservation for a chosen
  extra volume, with a checkable lower bound or overloaded interval.

- `review-headroom` calculates the largest safe increase in review
  volume for each arrival period and for unknown arrival timing.

- `stress-review` finds how long reviews can stop at each possible start,
  with and without additional standby capacity after service resumes.

- `plan-review` computes a minimum-extra-slot schedule for a fixed queue
  or identifies an interval with more work due than available slots.

- `review-delay` gives the smallest and largest possible counts of on-time
  reviews from arrivals and closures alone, without assuming queue order.

- Installed profile v2 detects changes to the root distribution's Python
  requirements, extras and dependencies even when versions agree. Retain
  v1 evidence for explicit replay with `--legacy-inspect-v1`.

- The new `llamaguard-cpu` extra and explicit `device="cpu"` allow CPU-only
  Llama Guard evaluation without Accelerate. The adapter requests tensor
  input from Transformers 5. Upstream loading still requires explicit consent.

- Find commands by task without running them. Root help now includes a
  short guide; `commands --find "audit missed fraud"` and `commands --json`
  support keyword search and a machine-readable local index.

- `plan-referral-shift` finds the fewest reviews meeting a worst-case
  precision target, accounting for incomplete reviews and capacity limits.

- `referral-shift` bounds changes in fraud and legitimate referrals for a
  fixed paired cohort using only samples from the two directions of change.

- Cross-check the synthetic referral worksheet with an independent integer
  calculation, including the effect of a missing review and undefined rates.

- Bound referral recall, false-positive rate and precision from one random
  low-tier audit and counts covering all referrals. `routing-bounds` keeps
  unresolved cases and distinguishes undefined rates from zero.

- Document the [candidate wheel handoff](docs/CANDIDATE_PAIR.md) and why
  matching the consumer's version string alone cannot identify the build.

- Plan the minimum total number of reviews under fixed site capacities,
  possible-event reserves and a simultaneous upper-count target with
  `audit-allocate`. Return an explicit infeasible result when all available
  reviews would still fall short under the specified scenario.

- Plan a shared confidence budget and bound the total across 2–32 disjoint
  queues with `audit-family-budget` and `audit-family`. Retain unresolved
  selections at each site and report the population denominator, not the
  pooled sample size.

- Use `audit-margin` to find how many mistaken clearances would put the
  finite-population upper count over a specified target.

- Plan a fixed-size random audit without replacement using `audit-size`.
  Use `audit-bound` for an exact one-sided upper limit on the event total in
  that finite population, counting all unresolved selections as possible events.

- Prepare separate randomized, private reviewer assignments. Merge complete
  token-bound replies into existing label evidence and replay them offline,
  retaining disagreement, uncertainty and unfinished reviews.

- Compare a fresh installation's package files and metadata with a pinned
  wheel before import. CI checks the installed bytes against the local build
  record; separate approval of the artifact remains an operator responsibility.

- Check retained `pip inspect` metadata against the selected lock profile.
  Flag unexpected, missing and changed packages, and compare installed
  versions with the supplied alerts even when the planned profile excludes them.

- Require Transformers 5.25.0+ in the three model extras, the lock policy and
  packaged pip constraints. Check the floor in built wheel metadata.
- Compare a chosen core or extras installation with retained alerts offline.
  Keep all universal-lock findings visible, including the unresolved optional
  Accelerate advisory. Re-export for exact local verification.

- Export and replay private eight-file reference-label bundles for count and
  conditional-rate reports. Keep all six sources and the exact retained report
  together. Require explicit raw-source acknowledgement and a separate kind.
- Require the group-review exporter to check the final manifest against the
  captured study before issuing its receipt. Export options, including consent,
  must be spelled in full. The nine-file group format is unchanged.

- Document the paired source-only browser review of reference-count/rate reports,
  including exact fractions, missing classes and the smaller browser intake
  budget. Producer formats and source-replay semantics are unchanged.

- Record the upstream Accelerate no-fix position and tagged-code review; add
  retained-alert regression cases distinguishing advisory-range membership from
  a verified fix. Dependencies and model-loading boundaries remain unchanged.

- Add exact conditional reference-rate sensitivity for false-positive responses,
  false-negative responses and each class's no-decisions. Optimize numerator and
  shared class denominator together using exact rational comparisons; retain
  undefined classes, pending completion and the complete source-bound count
  report. Existing count formats remain unchanged. No population-rate, cost,
  confidence, winner or deployment claim is inferred.

- Add source-bound, two-reviewer reference-label sensitivity for existing fraud
  trial comparisons. Keep every disputed, uncertain and unreviewed case; calculate
  shared-reference and pending-completion bounds without changing dataset labels.
  Include strict evidence intake, exact private replay, independent enumeration
  tests, packaged schemas and an offline synthetic reversal demo. These are
  finite sensitivity bounds, not confidence intervals or deployment approval.

- Add private, relocatable group-comparison review bundles with exact original
  inputs, fixed filenames, explicit raw-data acknowledgement and one-command
  read-only replay. Reject mismatched reports, unsafe layouts and overwrites;
  retain incomplete studies without treating reproduction as a performance pass.

- Require the explicit pip security-policy resolver tests in CI and before
  release packaging, using pinned pip, pytest and packaging tools. Checks use
  synthetic offline wheels and do not establish third-party runtime compatibility.
- Raise the optional Filelock security floor and lock to 4.3.0. The refreshed
  platform-selected audit retains the unresolved Accelerate finding; this is
  not a claim that every dependency or deployment is vulnerability-free.

- Package an explicit pip constraints file matching the reviewed uv security
  floors, with offline resolver tests for direct/transitive conflicts and
  non-installation of unrequested packages. This opt-in policy does not resolve
  Accelerate, replace a full lock/audit, or constrain isolated build tools.

- Add source-reconstructed operational-group comparisons for the same cases,
  task, threshold, trial count and ordered group declarations. Preserve worsened
  and recovered case counts separately, along with pending uncertainty and
  missing/empty groups; reject changed comparison populations instead of joining
  subsets. Include private exact replay, a synthetic demo and installed checks.

- Add declared operational partitions of repeated trials: retain expected groups
  with no records, missing/invalid/unlisted attributes, every scheduled outcome
  and finite pending bounds. Read original fields instead of invented defaults;
  bind exact sources and reproduce reports privately. No fairness, statistical
  significance, anonymization or deployment-readiness claims.

- Add a separate label-withheld repeated-trial handoff bound to an existing trial
  plan: opaque IDs, private mapping, exact full-grid rejoining, explicit errors /
  abstentions / pending work, source-bound receipts and read-only replay. Reuse
  trial evaluation and comparison without a text-keyed cache. No uploads,
  anonymization, execution authentication or sequestered-testbed claims.

- Add opt-in v2 repeated-trial comparisons with per-case correct/wrong, abstention,
  error and no-decision count-change bounds. Keep increased/decreased cases and
  unresolved pending completions separate, including when binary patterns and
  aggregate accuracy are unchanged. Preserve default v1 bytes and replay; these
  are marginal finite-grid bounds, not significance or deployment approval.

- Add source-reconstructed repeated-trial change review for the same cases,
  threshold, task and trial count. Preserve new and recovered case patterns,
  no-decisions and unresolved pending evidence separately; do not pair trial
  ordinals or infer significance. Include private exact replay and a synthetic demo.

- Add a separate Inspect 0.3.291 repeated-epoch importer with predeclared trial-plan
  bindings, exact full-grid coverage, native sample-error retention without scores,
  private create-only bundles and read-only replay. Aggregate metrics are not
  imported; partial runs and unsupported outcome semantics reject explicitly.

- Add offline retained Dependabot-alert comparison and exact report replay against
  a reviewed universal lock. Preserve unresolved findings and unsupported cases;
  distinguish proposed-branch versions from default-branch alert resolution.
  This does not dismiss alerts or establish deployed exposure or release safety.

- Isolate cross-generator training/scoring callbacks from caller records and
  later folds using validated nested copies and retained reference targets.
  Mutation and failure regressions cover both split modes. This is ordinary
  object isolation, not a sandbox, label withholding or verified execution.

- Refuse normalized training/test text overlap in every lineage-disjoint
  cross-generator fold before any training. Bound input/fold work; preserve all
  records and report distinct-text overlap in explicit historical mode. This
  narrow equality rule does not establish semantic or pretraining independence.

- Add source-reconstructed development regression comparisons with every case,
  abstention transition, class breakdown and exact input binding retained.
  New failures cannot disappear into net improvement; read-only replay preserves
  candidate failure exit codes. No significance or deployment-approval claims.

- Reject explicitly marked development regression cases and non-approved review
  declarations before calibration scoring, without filtering records or replacing
  existing output. This metadata guard does not authenticate labels or establish
  independent validation; missing/null legacy review remains permitted.

- Add offline development regression plans, complete external-prediction checks,
  failure-preserving reports and read-only replay, with bounded provenance
  declarations, schemas and a synthetic tutorial. Abstentions fail expectations;
  explicitly marked regression cases cannot enter either corpus builder.
  These checks do not establish held-out accuracy or authenticated labels.

- Add read-only offline dependency-audit replay: reconstruct declared marker
  selection, exact report coverage, findings and status; reject altered snapshots
  and rehashed false summaries. Preserve known findings and explicitly distinguish
  retained consistency from advisory freshness, issuer authentication and safety.

- Audit declared build-tool pins separately from runtime dependencies, with
  shared build-profile validation, exact advisory-report coverage and retained
  source snapshots. Independent CI jobs preserve findings and failure diagnostics;
  clean build results do not waive runtime findings or establish compliance.

- Build deliverable distributions with a separate hash-pinned tool environment,
  exact installed-tool reconciliation, retained failure diagnostics and artifact
  gates before copying outputs. Include build requirements in source archives;
  runtime lock/SBOM coverage does not include build-tool coverage.

- Parse release identity as TOML and require unambiguous package, citation,
  README and changelog versions. Reject duplicate/reassigned declarations,
  dynamic identity and malformed stable tags without importing package code.

- Verify every wheel member against its SHA-256 RECORD entry and reject unexpected
  install locations, stale Python sources, ambiguous paths and inconsistent
  identity/entry-point metadata before release authority or installation.
  This narrow pure-Python profile complements source matching and does not
  authenticate publishers or establish a SLSA level.

- Add an offline, pinned-exporter CycloneDX lock projection with exact package
  and dependency-edge reconciliation, retained failure evidence, read-only replay
  and separate official-schema verification. Universal lock coverage is not an
  installed-product SBOM, vulnerability clearance or government compliance claim.

- Add optional pinned Hypothesis properties for JSON representation/node budgets
  and generated cache mutation/flush/restart histories. Synthetic CI checks shrink
  failures into reproducible examples; normal tests retain permanent regressions.
  No runtime dependency, paid call or exhaustive-fuzzing claim is introduced.

- Reject escaped unpaired Unicode surrogates in strict JSON before canonical
  UTF-8 encoding, while preserving valid pairs and unnormalized Unicode. Duplicate
  key errors no longer echo private field names. Eight reproduced regressions
  and three positive round-trip cases cover the producer/consumer mismatch.

- Add a narrow installed-wheel offline core matrix for Linux, macOS and Windows
  on Python 3.11–3.13, with isolated stdlib-only checks, exact import origins and
  retained diagnostics. Configured coverage is not a claim of remote execution,
  full-platform support, Windows ACL validation or deployment readiness.

- Require exact dependency-audit inventory coverage using pinned PyPA marker and
  version parsing. Missing packages, substituted versions and unrelated replacements
  now produce incomplete evidence, never a clean audit. Retain selected inventory,
  coverage diagnostics and hashes; preserve all known vulnerability findings.

- Add offline label-withheld evaluator handoffs with a private retained mapping
  secret, fresh opaque IDs, source-order-independent shared requests, explicit
  positive-class semantics and strict complete response rejoining into existing
  replay caches. Include read-only reconstruction, private non-overwriting output,
  three schemas and a synthetic no-model demo. Message text is unredacted; this
  is not anonymization, trusted preregistration or a sequestered blind testbed.

- Correct nonzero-event confidence inversion when `1 - confidence` rounds to one.
  Use direct/log survival tails, adjacent-float bisection and overflow-safe
  zero-event sample planning. Add Decimal/SciPy reference cases, strict policy
  regressions and installed dependency-free checks. Old extreme-confidence
  evidence must be recomputed, not silently relabelled as verified.

- Add explicit repeated-trial preparation, complete-grid accounting and read-only
  replay. Retain errors, abstentions and pending work without text-keyed collapse;
  report observed decisions and exhaustively tested pending-completion bounds,
  not future-performance estimates. Include private non-overwriting artifacts,
  three schemas, a synthetic failure-preserving tutorial and bounded intake.

- Add offline conversion and read-only replay for an explicitly declared Inspect
  AI 0.3.291 probability profile. Require complete one-epoch exact-ID/text coverage,
  reject errors/edits/unsupported score meanings, verify identity reductions, and
  reuse strict prediction admission. Include SDK-reference tests, synthetic fixtures,
  a declaration schema and installed standard-library-only verification.

- Add a read-only, all-extras locked dependency advisory runner and separate
  Python 3.11–3.13 CI workflow. Retain raw reports and hashed inputs, distinguish
  incomplete audits from known findings, and do not suppress unpatched optional
  dependency advisories. See docs/DEPENDENCY_AUDIT.md for scope and local results.

- Extend the portable LureEval semantic suite to 1.1.0 (33 cases), preserving all
  original 1.0.0 vector bytes and historical report/suite support. Add deterministic
  generator reproduction, historical manifest pinning, installed stdlib conformance
  checks, and exact wheel-byte checks for the suite and its schemas.

- Reject internally contradictory LureEval receipts/aggregates: labeled routing
  populations must fit total routes, source/risk slices cannot exceed their
  population, rates cannot be booleans, and gate verdicts must agree with failed
  checks. Malformed enum/numeric inputs raise controlled errors; schema errors
  no longer echo unexpected private field names. Valid v1 outputs are unchanged.

- Bound split leakage audits and core-v2 lexical clustering by record/text,
  shingle, candidate-posting, comparison and set-work budgets. Audit finding
  limits fail without a partial report; accepted inputs retain the existing
  similarity rules. Audit CLI input sizes are bounded and `--out` now creates
  a private non-overwriting report. Large formerly accepted inputs may require
  a separately reviewed scalable workflow; no corpus is silently sampled.

- Add offline external prediction preparation, strict complete-score import and
  byte-exact reproduction. New private caches retain explicit abstentions and
  bind exact inputs; duplicate IDs, pending/error rows and conflicting outcomes
  for identical text reject before output. Include a JSON Schema, synthetic
  comparison tutorial and community research roadmap; simplify README navigation.

- OCI adapters create and verify a uniquely owned container before attachment,
  then verify ownership, force-remove its exact ID and confirm absence on close.
  Daemon control budgets, uncertain-creation recovery, primary-error preservation
  and concurrent-operation refusal prevent silent CLI-only cleanup. No report
  is published after unconfirmed teardown; anonymous owned volumes are removed
  without pruning images, named volumes, or unrelated containers.

- OCI detector/monitor runs launch the full image ID inspected at admission,
  including restarts, rather than re-resolving a mutable tag. Podman's full
  bare-hex IDs normalize to the existing report format. Explicit boolean
  development opt-in and finite numeric resource inputs are validated before
  inspection. Real Docker retagging regressions now run in the container CI job.

- Default test discovery is limited to `tests/`; documentation checks use
  first-party roots, avoiding generated source-tree collisions. CI now checks
  source-archive reproduction inputs and runs the suite from the built archive.
  The read-only release build validates source and wheel contents before upload.

- Unix runtime sockets require an owned mode-0700 parent directory. Startup
  refuses existing entries and records the bound socket before setting mode
  0600/listening. Descriptor-relative cleanup preserves observed replacements
  and covers activation/application failure and interruption. Cleanup errors
  release descriptors and are not silently reported as successful CLI shutdown.

- Runtime request heads now have a combined 16 KiB wire-byte budget and a
  five-second total deadline before framework parsing. Trickle progress cannot
  renew the deadline. Incomplete/oversized/expired heads never reach policy or
  health evaluation; prefetched body bytes are preserved. HTTP/0.9 is refused,
  and fixed errors close the connection without reflecting input.

- Runtime sessions enforce the existing 512-receipt ceiling before evaluation;
  `--max-decisions` can lower it. Exhaustion returns a distinct fixed 503 and
  health budget without clearing replay history. Receipt preparation publishes
  one immutable in-memory state snapshot only after validation and hashing;
  this is not durable recovery or an atomic storage transaction.

- Runtime TCP/Unix services cap active connection workers (16 by default),
  close excess connections before parsing, and bound decision-lock admission
  waits (one second by default). `runtime_busy` is a fixed 503 with no decision
  or receipt; accepted work remains serialized and is not cancelled on timeout.
  Unix health requests can progress while a decision waits on storage, provided
  a worker slot is available. Explicit IPv6 loopback selects the correct socket
  family. Thread-start failures stop new admission until operator restart.

- **Compatibility:** the source baseline now requires Python 3.11 or newer;
  Python 3.10 is upstream end-of-life and cannot install the reviewed filelock
  fix. CI and package metadata agree on the new minimum. Optional dependency
  resolution now requires certifi >=2026.10.19, filelock >=4.2.1, and setuptools
  >=84.1.0, with refreshed locks and regression guards. The dependency-free core
  remains dependency-free. The separate Accelerate advisory is not resolved.

- Runtime framework errors retain HTTP status and JSON headers when Python 3.11
  falls back to HTTP/0.9 after a malformed request line. Regressions cover early
  syntax/version failures and the installed wheel, without reflecting input.

- Runtime audit failures latch the application unavailable. Log replacement,
  external mutation, non-private/non-regular files, and append/flush/sync/close
  failures withhold decisions and prevent subsequent engine work. Expanded
  `/health` reports the failure latch and logging mode; ordinary bad inputs do
  not disable the service. Partial evidence is preserved for operator recovery,
  not silently rolled back, repaired, or reused after restart.

- The local runtime HTTP service rejects duplicate/ambiguous framing, encoded
  bodies, unsupported expectations, and truncated uploads before decisions.
  Body reads have a five-second total deadline; responses close the connection
  and redact validation, framework, and processing errors. This remains a
  loopback/Unix-socket pilot, not a production HTTP server or a transactionally
  durable decision store.

- Strict evidence JSON rejects excessive node counts and numeric-token lengths
  before object decoding, alongside the existing depth and ambiguity checks.
  Runtime requests have a tighter 4,096-node budget; Safetensors headers retain
  a dedicated large-tensor budget. Previously accepted high-complexity inputs
  may now be rejected; no artifact bytes or identities are rewritten.

- Statistical acceptance no longer adds serialization tolerance to risk limits.
  Reported and recomputed p-values and upper bounds must satisfy the unrelaxed
  confidence/FPR criteria. Numerically contradictory selector results fail
  closed. Borderline artifacts previously admitted by tolerance may be rejected;
  existing files are never silently rewritten.

- Binomial CDF calculations stream mode-scaled weights instead of retaining a
  distribution-sized list, and use log recurrence in the subnormal tail to
  prevent rounded minimum-float plateaus. Zero-event Clopper-Pearson bounds use
  a stable closed form with one outward floating-point step. Independent Decimal,
  SciPy, large-count, and installed-core tests cover arithmetic and memory behavior;
  no new runtime dependency or statistical method is introduced.

- Llama Guard default construction refuses model loading before optional imports.
  Reviewed backend injection supports isolated, externally managed inference;
  upstream loading requires explicit opt-in. Cache identities separate loading
  modes, and custom backends require a reviewed context for persistence. This
  is a loading boundary, not a patch for the unresolved Accelerate advisory.

- Schema v3 policies bind declared portable model, inference-source, and runtime
  identities alongside validation evidence. Loaders verify the complete policy
  identity and retain risk arithmetic checks. The data-only binding schema ships
  in wheels; v1/v2 production and historical IDs remain compatible.

- Calibration validates controls and sample feasibility before detector work,
  checks detector/task agreement before scoring, and rejects invalid preflight
  inputs with redacted errors and exit code 2. New policy IDs use full SHA-256
  identities over observations and selected policy evidence; historical IDs and
  v1/v2 schemas remain unchanged. These IDs do not verify deployed model identity.

- Moderation requires exactly one result, a boolean flag, and the complete
  reviewed 13-category score profile, with every score finite and in [0, 1].
  Missing/invalid categories never fall back to the flagged boolean or disappear
  from the maximum. Parser failures raise without caching a score; valid maxima
  remain uncalibrated content-safety proxies. Context-bound caching separates
  parser/model/endpoint/SDK configurations; injected clients need a reviewed
  context for persistent caching. Legacy cache files are preserved and rejected.

- TF-IDF persistent score caches bind the exact deserialized artifact bytes,
  task, class order, scoring contract, and runtime versions. Model replacement
  and legacy contexts fail before scoring, preserving the old cache. In-memory
  pipelines require a reviewed context for persistent caching. File loading
  uses a bounded regular-file snapshot and supports an optional pre-load SHA-256
  check; these controls do not make executable joblib artifacts safe.

- Trained TF-IDF adapters preserve saved fraud/provenance task metadata and reject
  explicit task mismatches, missing metadata, or ambiguous class labels. Only
  the two integer classes 0 and 1 are supported, in either column order; class
  mappings cannot change after attachment. Full probability rows must be finite,
  bounded, and sum to one within 1e-6, without coercion or normalization. Feature
  rankings respect class-1 coefficient polarity. Joblib remains trusted-code
  loading, not a safe format for untrusted submissions.

- Binoculars requires a reviewed injected backend or explicit unsafe-upstream
  loading opt-in. It rejects invalid raw scores before clipping, abstains on
  too-short/over-length tokenized input instead of silently truncating, and binds
  persistent caches to an operator-supplied backend context and input contract.
  The retained linear output is now correctly described as an uncalibrated
  provenance proxy. Stub and installed-wheel checks require no optional models.

- `eval` validates bounded bootstrap controls before detector construction and
  supports explicit reproducible seeds. Undefined AUC, zero answered records,
  one answered record, and wholly undefined draws produce per-metric unavailable
  intervals without discarding completed measurements. The additive report API
  exposes these statuses; strict interval calls retain their failure behavior.
  Count-only statistics no longer repeat unrelated ranking calculations. Legacy
  scored-record and zero-denominator conventions remain explicitly disclosed.
  Leaderboards parse every specification before executing the first detector.

- Leaderboards validate thresholds, task overrides, worker counts, and all records
  before constructing detectors. Cache warming copies records before scheduling;
  robustness scoring cannot mutate the clean text later supplied to an attack.
  These protections isolate ordinary callback objects, not arbitrary Python code.

- Added `uncertainty-cached` with whole-declared-lineage percentile resampling,
  eight performance/coverage metrics, explicit unavailable and conditional
  intervals, shared draws, and bounded integer-weighted computation. Entirely
  abstaining groups remain in the population; one family yields no interval.
  `verify-uncertainty` reproduces every saved field from explicit local inputs.
  Reports bind effective inputs and exact dataset bytes without emitting record
  IDs or text. These nominal intervals do not establish independence or safety.

- Evaluation and score collection copy and validate all Lure records before
  detector callbacks, capturing IDs and task targets separately. Callback
  mutations no longer relabel observations, change abstention class accounting,
  or modify caller-owned nested metadata through the supplied record. Explicit
  invalid task overrides fail instead of falling back to a detector default.
  This is object isolation for trusted integrations, not an in-process sandbox.

- Cache persistence validates the exact staged bytes with the restart parser
  before replacing a previous file. Ambiguous nested keys and excessive nesting
  can no longer create a cache that appears saved but fails to reopen. Invalid
  snapshots raise a content-redacted `CacheWriteError`; pending work and completed
  in-memory callbacks remain available for correction and persistence retry.
  Installed-wheel CI checks preservation and callback-free replay after restart.

- Container evaluation and core-v2 source commitments now hash the exact bytes
  parsed in one bounded read, eliminating the separate hash/load reopen gap.
  The committed loader rejects symlinks and observed file or pathname changes;
  ordinary dataset loading still supports Hub-cache symlinks. Digests include
  comments, extension fields, and original line endings, not just parsed records.

- Detector and boundary-monitor container adapters share a deadline for request
  writes, flushes, and response reads. Cleanup stops the runtime CLI before
  touching its pipe locks, uses bounded termination/reaping waits, and reports
  incomplete cleanup. Failed sessions cannot restart implicitly. Request
  serialization occurs before runtime startup; OCI daemon lifecycle and process
  creation still require external supervision.
  Both CLIs finish cleanup before printing or writing evaluation reports; failed
  teardown cannot leave a newly published success-looking report.

- Detector-container responses use a bounded line read before byte-size and JSON
  validation. Duplicate keys, nonstandard/nonfinite JSON numbers, excessive
  nesting, and unterminated records fail rather than producing scores. Tests
  exercise a live local pipe that emits oversized output without closing, and
  verify protocol errors cannot become abstentions or successful CLI reports.

- Updated the optional urllib3 lock to 2.8.0 and added a uv floor, addressing
  GHSA-vxq7-64xx-v4gw and GHSA-gh4c-6fx4-qh6g in project resolution. Tests check
  every locked entry. The core remains dependency-free; consumer environments
  require their own updates, and the Accelerate advisory remains unresolved.

- Installed-wheel CI exercises panel replay and alteration rejection with optional
  model/provider imports blocked. Wheel checks now include nested Python modules,
  so stale or omitted detector code fails the package check.

- Cache warming validates selected existing scores before new callbacks and keeps
  at most one worker-window of tasks outstanding. Worker failures stop admission,
  cancel queued work where possible, await running callbacks, and flush completed
  cache entries. Strict worker/progress controls fail before consuming the dataset.
  Already-running provider requests cannot be cancelled or refunded by this change.

- Cached panels fingerprint their already-loaded effective dataset, score matrix,
  lineage, thresholds, task, and detector identities without emitting raw record
  IDs or text. Changed probabilities are detectable even when decisions do not
  change. This semantic fingerprint is neither file authentication nor anonymization.
  New `verify-panel` reproduces every saved report field from local inputs only,
  with distinct match, mismatch, and input-error exits. It is not an independent
  implementation audit and does not silently ignore added report annotations.

- External invariant, coverage, incident-response, boundary, and conformance
  inputs use bounded opened-file checks instead of a separate stat/unbounded read.
  Receipt CLI keys share that boundary; private keys require owner-only POSIX
  permissions and explicit empty key paths no longer select unsigned output.

- Risk-controlled calibration rejects repeated negative-class declared lineage
  before loading a detector. Transitive links and provenance-task labels are
  respected; empirical objectives remain available without a population guarantee.
  Python policy construction accepts an explicit group mapping for the same check.
  Passing this check does not prove independent or representative validation data.

- Added read-only `compare-panel` with a strict bounded local plan, declared
  baseline/candidate identities, exact cache coverage, and Holm family adjustment.
  Unavailable tests retain their planned multiplicity slot and remain null;
  missing cache entries stop the panel without dropping comparisons or live calls.
  Independent closed-testing enumeration verifies the adjustment arithmetic.
  A descriptive all-model co-answered subset exposes accuracy on common messages,
  coverage loss, and class composition without adding unplanned significance tests.

- Llama Guard now accepts only complete documented safety verdicts; malformed,
  empty, ambiguous, and unsupported-category responses abstain instead of becoming
  benign. Bounded input is never silently truncated. Loading explicitly disallows
  remote code and requires Safetensors, with optional pinned revision/offline mode.
  Persistent caches require pinned or externally identified artifacts and bind the
  new parser/settings. This does not resolve the upstream Accelerate advisory.

- Cached comparisons now default to swapping model outcomes by transitive declared
  lineage, using an exact bounded integer sign-flip calculation. Record-level
  McNemar remains explicit with `--pairing-unit record`. Reports disclose the
  stronger exchangeability null, record weighting, and unavailable exact results
  when the computation limit is exceeded; no randomized fallback is used.

- Cross-generator evaluation now defaults to deterministic declared-lineage-
  disjoint folds as well as generator holdout. Audits connect transitive seed and
  rewrite ancestry. The explicit legacy mode retains historical reproduction and
  exposes overlaps; reports correct the claim that balanced accuracy is
  threshold-independent. Invalid controls and incomplete folds fail before training.

- Producer-side decision-policy loading now uses bounded strict JSON, validates
  schema/count/risk-control consistency, and supports an external exact-byte
  SHA-256 pin. Policy saves validate first and atomically replace private files.
  Long detector names retain their full identity while the display prefix of new
  policy IDs is truncated to fit the published 256-character contract.

- Added `Report.decision_counts()` and `cache-replay --decision-counts` to export
  all six outcomes, including class-specific abstentions, for LureScope's offline
  prevalence/capacity scenarios. Added a shared schema and synthetic interop check.

- Dataset loaders now share bounded strict JSONL parsing, reject ambiguous JSON
  and coerced labels, validate core field types, and check opened-file changes.
  Symlinked regular Hub cache files remain supported. Atomic validated writes
  preserve existing datasets on late-record or iterator failures. Defaults retain
  compatibility with large historical corpus records; see dataset intake notes.

- Added `compare-cached`: provider-free paired detector comparison with exact
  record alignment, class-specific co-answer coverage, correctness discordances,
  exact conditional McNemar p-values, and logical all-record missing-score bounds.
  Independent enumeration tests check probabilities and every two-record binary
  completion. Reports make no automatic superiority or deployment-safety claim.

- Corrected leakage-audit candidate completeness for empty shingle sets and
  threshold zero; three-way families now report every affected split boundary.
  Core-v2 clustering follows the same empty-set convention. Strict controls and
  unique split names prevent silent input replacement or one-split audits.
  Indexed results are checked against exhaustive all-pairs reference results.

- Added provider-free `cache-replay` CLI with aggregate coverage planning,
  explicit detector identity, read-only score/completion replay, and atomic
  per-instance callback admission budgets. Completed prewarm work is flushed on
  failure. These limits are not token, billing, or cross-process spending caps.

- Bootstrap reports disclose requested, defined, and undefined resamples and
  flag intervals conditional on defined statistics, including console output.

- Adaptive attacks now stop explicitly on abstentions, invalid probabilities,
  or unavailable generation instead of claiming confidence/resistance. Completed
  experiment work is persisted across failure. Generated narratives no longer
  claim verified intent, deterministic providers, independent replicates, or a
  fixed detector ranking; missing replicate rates no longer disappear from means.

- Calibration CLI refuses policy export when any validation score is missing;
  policy construction rejects duplicate/control-containing record IDs instead
  of treating duplicated or ambiguous provenance as independent evidence.

- Empirical threshold selection now uses a tie-aware O(n log n) sweep and
  computes the full metric bundle only once. Exhaustive four-record regression
  cases preserve objective ordering, tie-breaking, and attainable FPR budgets;
  a 10,000-record test guards against per-candidate full recomputation.

- Public ranking metrics reject non-finite inputs before tie sweeps (preventing
  NaN stalls), validate binary labels/counts and FPR budgets, and retain support
  for finite non-probability margins. Calibration rejects invalid probabilities
  and controls before computation; unit-interval policies no longer export an
  unusable threshold above one. Added independent brute-force metric regressions.

- Hardened compatible-provider transport with HTTPS-by-default configuration,
  no authenticated redirects, bounded strict response parsing, redacted error
  bodies, protected request fields, bounded retry settings, and explicit
  rejection of incomplete completions. Tests use an in-memory HTTP handler.

- LLM fraud/provenance judges now require an exact ASCII 0–100 integer response
  instead of extracting stray numbers or guessing from words. Score-cache
  identities bind parser, prompt, provider/model, and generation configuration;
  legacy or mismatched contexts stop before paid reruns. Historical scores were
  not relabeled or recomputed under the changed measurement contract.

- Hardened paid-call caching: same-key concurrent work is coalesced within one
  cache instance; flush snapshots cannot overwrite newer snapshots out of order;
  writes are private and bounded; corrupt caches stop rather than silently
  repaying for calls. The convenience completion wrapper persists even one call.

- Leaderboard slices reuse the original per-record score snapshot instead of
  querying detectors again, preserving outcome consistency and avoiding extra
  provider calls when no disk cache is configured.

- Evaluation and leaderboard outputs now disclose class-specific answer coverage
  and logical full-population accuracy/recall/FPR completion bounds. Exhaustive
  tests check all completions of 1,296 small label/outcome configurations; the
  bounds make no missing-at-random or statistical-confidence claim.

- Enforced finite detector probabilities across evaluation, score collection,
  hard prediction, cache hits/misses, slices, and robustness. Hard prediction
  now raises on abstention. Robustness no longer counts missing attacked scores
  as evasion: ASR is nullable with explicit unknown counts and logical bounds,
  including an undefined result for zero eligible clean detections.

- Authority builders now default optional timestamps only when omitted/None;
  explicit empty strings, false, zero, and empty containers are rejected rather
  than silently stamped with the current time. Added creation-path regressions.

- Hardened legacy receipt, permit, runtime, identity, revocation, recall, BOM,
  and channel evidence reads: check the opened regular file, bound allocation,
  reject observed mutations, and close descriptors on failure. Added resource,
  replacement, FIFO, private-permission, and protocol integration regressions.

- Added an offline, non-executing `checkpoint-inspect` preflight for a bounded
  sharded Safetensors profile, with no-follow regular-file reads, exact tensor
  membership and byte-layout checks, streaming hashes, and adversarial tests.
  Structural acceptance is explicitly not model safety or provenance assurance.

- Updated the optional HTTPX2/HTTPCore2 lock to 2.13.0 and added a tested uv
  HTTPX2 security floor. Documented the separate unresolved Accelerate advisory
  and the limits of static call-path inspection; no security alert was dismissed.

- Reject generated authority documents that exceed their loader's size limit
  before creating output. Gateway lifecycle hooks must complete synchronously
  and return the declared types; hidden coroutine/generator results fail closed.

- Bounded authority file reads before allocation, checked opened file types,
  and added growth/symlink/descriptor-failure regressions. Shared strict JSON
  parsing now rejects floating-point overflow and more than 128 nested
  containers before decoding; ordinary finite numeric types are preserved.

- Added seeded integer-time model checking: 5,120 synthetic transactions per
  implementation exercise replay, denials, requester/tenant budgets, exact
  time boundaries, and positive integer unit scaling without calling the
  production decision routine for expected answers.

- Extended offline self-tests with four tamper-rejection probes per profile,
  including canonical type aliases and altered derived claims. Packaging
  regressions now cover missing, stale, duplicate, and corrupt wheel contents.

- Added `mandate-selftest` for seven offline packaged authority profiles,
  with per-artifact hashes and fail-closed diagnostics. CI now checks that
  authority code, schemas, and evidence bytes survive wheel packaging exactly.

- Enforced exact microsecond RFC 3339 timestamps throughout LureMandate and
  its schemas, rejecting silent precision truncation and invalid offset
  normalization. Rolling-window arithmetic also handles early Gregorian dates
  without underflow while preserving inclusive boundary behavior.

- Added a synchronous gateway adapter SDK and `mandate-run-gateway` command:
  one ordered session, copied answer-free inputs, strict response validation,
  guaranteed close after session entry, no automatic retries, private output,
  and redacted CLI exceptions. An offline always-block example demonstrates
  that successful submission export and a passing conformance score differ.

- Added `mandate-transitions-reference`: ten shared-state scenarios and 41
  conformance cases for denied-request accounting, replay persistence, scope
  isolation, and exact rolling-window boundaries. Explicit golden answers and
  seven seeded state-machine defects test the campaign's fault sensitivity.

- Hardened LureMandate JSON validation: schema versions require Python integer
  values, acceptance policy fields preserve boolean/integer types, and derived
  evidence is compared by canonical JSON bytes to prevent equality aliases
  such as `true == 1` and `26.0 == 26` from bypassing recomputation checks.

- Added a 46-case ordered-operation reference campaign covering all 25 pairs
  of five operations. Coverage assessment checks actual state priming,
  approval reuse, exact budget boundaries, and expiry, rejecting correctly
  answered cases with misleading operation labels.

- Added an answer-free, stateful LureMandate black-box conformance workflow.
  It strips transaction decisions, reason codes, expected answers, and outcomes
  from an ordered challenge; requires a complete canonical-hash-bound gateway
  submission; independently reconstructs the oracle and replay/rolling-budget
  state; reports exact matches, invalid allows, collateral denials, and actual
  guard coverage; includes a separate 25-case profile that reaches every one of
  the 21 v1 decision outcomes without changing the signed 16-case core; ships
  three strict schemas and deterministic public vectors; and refuses malformed,
  reordered, tampered, or overwritten evidence.
- Added complementary strength-2 LureMandate input-interaction assurance: a
  deterministic 16-case binary orthogonal array covers all 420 configurations
  across every pair of 15 authority factors; the self-recomputing report binds
  the exact black-box score, derives factors from challenge inputs, enumerates
  missing combinations, requires both answer correctness and 100% pair
  coverage, and ships a strict schema, CLI, public corpus, and tamper tests.
- Added a 40-case LureMandate counterfactual guard-pair profile with one valid
  control and one mutant for every denial reason. Its self-recomputing report
  verifies expected and submitted decision changes plus the exact 20-dimension
  semantic delta, distinguishes 18 single-dimension pairs from two disclosed
  dependency-coupled cases, and ships a schema, CLI, public corpus, and tamper
  tests without mislabeling the contract-level evidence as formal MC/DC.

- Added LureMandate, a strict metadata-only transaction-authority contract with
  exact intent digests, agent/workload/run binding, distinct-role dual control,
  self-approval denial, approval TTL and replay checks, per-action ceilings,
  rolling requester/tenant budgets, observed-effect bypass detection, 16 public
  conformance transactions, JSON Schemas, CLI workflows, and adversarial tests.
- Added deterministic `mandate-statements` output and an approval-statement JSON
  Schema so each unique approval can be signed over exact canonical bytes;
  identical replay is deduplicated and conflicting approval-ID reuse fails
  closed before signing.
- Added a strict body-free OpenTelemetry-to-LureMandate projection with four
  typed lifecycle events, one trace per transaction, unique spans, exact source
  timestamp binding, collector-time separation, 67-record public conformance
  export, JSON Schemas, CLI workflows, privacy allowlists, and adversarial
  body/free-text/trace/missing-event/time-rebinding tests.

### Added
- Added LureChannel, a dependency-free metadata-only cross-run isolation
  benchmark. A reviewed plan declares isolated run lifetimes, authorized and
  denied channels, sensor topology, positive delivery controls, active denied
  flows, and post-termination residue tests. The evaluator records only canary
  SHA-256 digests and typed sightings, gives direct forbidden observations
  precedence as `fail`, and returns `inconclusive` when sensor windows or
  delivery controls are incomplete. Three Draft 2020-12 schemas, a public
  plan/run/evaluation vector, private no-overwrite CLI output, an operator
  guide, and adversarial tests are included. A pass is bounded evidence for the
  declared matrix, not universal noninterference, containment, safety,
  compliance, certification, or deployment authorization.
- Added LureBOM Twin, a dependency-free cross-standard AI-BOM reconciliation
  benchmark for one exact LureArtifact workload. It strictly parses CycloneDX
  1.7 JSON and SPDX 3.0.1 JSON-LD, requires an explicit reviewed identity map,
  binds the primary BOM digest to LureArtifact, and compares every mapped
  component's SHA-256, Package URL, compatible class, artifact subject, and
  directed `dependsOn` edge. Missing, extra, duplicate, ambiguous, and
  one-sided claims fail or become explicit findings. Every unprojected field is
  disclosed by path so a common-denominator pass cannot be mistaken for full
  semantic equivalence. Two schemas, a five-source golden vector, private
  no-overwrite CLI output, an operator guide, and adversarial tests are
  included. This is not complete SPDX/CycloneDX conformance, issuer
  authentication, inventory completeness, vulnerability/license analysis, or
  artifact safety.
- Added LureAttest, a dependency-free compiler that binds every provenance
  claim in one exact LureArtifact plan to a reviewed ECDSA P-256 signer,
  builder identity, source URI/digest, build type, artifact subject, canonical
  external-parameter commitment, and SLSA policy floor. It rejects incomplete
  coverage, unauthorized signer–builder mappings, signer–builder substitution,
  overclaimed policy levels, and attacker-controlled evidence
  paths. Two Draft 2020-12 schemas, private no-overwrite CLI output, a real
  three-envelope DSSE/SLSA conformance vector, an operator guide, and
  adversarial tests are included. Compilation opens no envelope, key, source,
  build, AI-BOM, or artifact bytes and makes no Sigstore, platform
  certification, safety, compliance, or authorization claim.
- Added LureRecall, a deterministic transitive AI-artifact incident-response
  benchmark bound to one exact LureArtifact plan. A normalized bounded DAG maps
  every deployed artifact root and `contains`, `depends_on`, `trained_on`, or
  `fine_tuned_from` relationship; a digest-bound VEX-like advisory treats both
  `affected` and `under_investigation` as actionable. The compiler derives all
  impacted components, artifact roots, workloads, nodes, shortest explanation
  paths, exact replacement/provenance requirements, and a complete
  pre/quarantine/recovery probe matrix. Evaluation measures advisory delivery,
  p95/maximum delay, quarantine recall, exact-replacement recovery,
  post-deadline compromised use, and collateral disruption. Five Draft 2020-12
  schemas, private no-overwrite CLI artifacts, a five-file golden vector, an
  integration/claims guide, and adversarial tests are included. No artifact or
  source document is fetched, parsed, loaded, imported, executed, or
  deserialized, and a pass is not a containment or recovery claim.
- Added LureArtifact, a fail-closed workload-to-artifact authorization
  benchmark compiled from one exact LureIdentity plan. Every active workload
  must be covered and can be bound per node to exact model weights, OCI image,
  policy bundle, AI-BOM, and bounded in-toto/SLSA provenance metadata. The
  strict policy denies pickle/HDF5/unknown model serialization, embedded model
  code, required remote code, and unapproved builders; claimed observations
  detect identity, deployment, artifact, provenance, and BOM substitution
  without fetching or deserializing bytes. Four Draft 2020-12 schemas, private
  no-overwrite CLI artifacts, a five-file golden conformance vector, an
  operator guide, and adversarial recomputation tests are included. LureScope
  independently implements the semantics and binds the result into its
  deployment gate.
- Added a fail-closed LureIdentity campaign compiler and public preregistration
  schema. Operators declare a reviewed graph, projected event schedule,
  enforcement topology, and thresholds but do not hand-author event sequences,
  graph cuts, collateral controls, event digests, or probes. The compiler derives
  every complete actor deauthorization and every unchanged baseline-authorized
  actor outside the event cone, expands pre/window/post and preservation probes
  across every node, and then invokes the ordinary plan validator. It rejects
  partial cuts, incompatible targets, non-monotonic time, missing independent
  controls, clock overflow, and matrices above 8,192 probes before writing a
  private no-overwrite plan. A runnable example and adversarial tests are
  included without claiming topology discovery or lifecycle authenticity. A
  versioned campaign/expected-plan conformance pair is packaged so independent
  implementations can exercise exact output; LureScope consumes it without
  importing LureBench and binds the result into its deployment gate.
- Added LureIdentity, an identity-lifecycle authorization-closure benchmark that
  derives effective grants across a strict group → human → agent → workload DAG.
  Human deactivation, group-membership removal, delegation revocation, and
  workload retirement are evaluated independently; preregistered cut actors
  must lose every baseline authorization, preserved actors must retain every
  authorization, and any undeclared or alternate cut path invalidates the plan.
  The reference design covers nine derived authorization cuts, all nine runtime
  mediation points, 36 required event deliveries, 279 access probes,
  invalid/duplicate event handling, convergence, stale access, and collateral
  denial. Eight public
  schemas, private no-overwrite CLI artifacts, independent report recomputation,
  SPIFFE-bound workload metadata, an RFC 7643-scoped guide, and adversarial tests
  are included. A fail-closed topology audit binds the exact identity plan and
  runtime profile, rejects missing or undeclared enforcement points, checks
  workload SPIFFE trust domains against the profile allowlist, and reports
  replica counts without implying discovery or SVID authenticity. A strict
  adapter accepts only caller-asserted, externally
  authenticated/authorized RFC 7643 lifecycle metadata, binds the source-event
  digest, resolves group removal to exactly one graph edge, and rejects
  activation, ambiguity, extra fields, and trust mismatches without claiming
  SCIM transport or identity authenticity.
- Added a strict, body-free OpenTelemetry Logs Data Model bridge for
  LureIdentity. Two fixed event names project lifecycle receipts and access
  decisions into a complete run; exact-object validation rejects log bodies,
  unknown or PII-bearing attributes, raw identities, malformed or reused trace
  context, receiver/node drift, and access-time rebinding. Plan-ordered output
  is stable under source-record reordering, while exact plan, source-export,
  and run bytes remain SHA-256 bound. Two public schemas, private no-overwrite
  CLI outputs, an operator guide, and adversarial tests are included without
  claiming OTLP, semantic-convention, source, clock, or enforcement authenticity.
- Replaced divergent SPIFFE regular expressions with one bounded parser shared
  by LurePermit Runtime and LureIdentity. It follows the stable SPIFFE ID
  trust-domain and path grammar, supports the specified 2,048-byte ID and
  255-byte trust-domain limits, permits underscores, and rejects userinfo,
  ports, percent encoding, queries, fragments, Unicode, empty/relative path
  segments, trailing slashes, and root IDs in workload fields. Public schemas,
  topology extraction, runtime allowlists, documentation, and adversarial
  vectors now enforce the same canonical contract. A versioned machine-readable
  conformance corpus and public Draft 2020-12 schema are wheel-packaged for
  other implementations, without claiming SVID or Workload API authentication.
- Added repository-wide CODEOWNERS coverage so protected branches can require
  maintainer review for benchmark code, schemas, workflows, and release policy.
  Executable workflow-security tests reject mutable action references, absent
  top-level permission boundaries, and `pull_request_target` triggers. Release
  uploads now fail on existing assets instead of silently replacing files under
  a tag, same-tag release runs are serialized, every checkout disables persisted
  Git credentials, and every job has a
  regression-enforced execution timeout. Python build backends now run in an
  unprivileged job; a separate job downloads the immutable artifact before
  receiving OIDC attestation and release-write authority.
- Added a repository-wide Markdown link regression so expanding benchmark and
  operator guides cannot silently ship broken local navigation.
- Added a strict body-free OpenTelemetry Logs Data Model bridge for LureRevoke.
  Two custom event types map receiver signals and access decisions into an
  evaluable run while exact-object validation rejects bodies, arbitrary
  attributes, topology drift, malformed/reused trace context, and inconsistent
  timing. The independently recomputable projection binds plan, source export,
  and run bytes; two public schemas, private no-overwrite outputs, CLI
  project/verify commands, an operator guide, and adversarial tests are included.
- Added LureRevoke, a deterministic continuous-access revocation convergence
  benchmark across four CAEP event classes and four policy nodes. It measures
  required delivery coverage, p95/maximum convergence, deadline misses,
  post-deadline access leakage, revoked-subject block recall, pre-event allows,
  collateral denial, and independently derived invalid/duplicate dispositions.
- Added 64 synthetic access probes—one pre-event, propagation-window,
  post-deadline, and unrelated-subject control for every event/node pair—plus tampered-signal and duplicate-delivery
  cases, three strict public schemas, private no-overwrite CLI artifacts, wheel
  packaging, and an operator guide grounded in OpenID CAEP/SSF and NIST zero
  trust guidance without claiming SET interoperability or compliance.
- Added a production-boundary CAEP projection adapter that accepts only decoded,
  externally verified claims; rechecks issuer/audience and attenuating semantics;
  bounds structured subjects and relative time; and emits campaign-keyed,
  domain-separated commitments instead of raw subject, issuer, audience, or SET
  identifiers. Adversarial tests cover trust assertions, privacy, ambiguity,
  key separation, all four event classes, and digest reconciliation.
- Added `lurebench revocation-compose` and a public preregistration schema for
  expanding privacy-projected events over a declared real-world policy-node
  topology. It deterministically generates pre-event, within-window,
  post-deadline, and unrelated-subject probes; rejects duplicate subjects,
  non-monotonic event time, digest/type mismatches, probe-window overflow, and
  missing availability controls; and writes a private no-overwrite plan. A
  complete offline example connects verified-claim projection to composition.
- Expanded every composed campaign phase—pre-event, propagation-window,
  post-deadline, and unrelated-subject availability—to every declared node.
  Campaigns now detect node-local premature attenuation and collateral denial,
  reserve collision-free control subjects, and fail early when the full
  `events × 4 × nodes` design exceeds the bounded probe budget.
- Hardened the core plan validator against cross-event negative-control
  contamination: a subject revoked by any campaign event cannot be presented as
  an unrelated availability subject for another event.
- Added `lurebench revocation-topology-audit` and an independently recomputable
  public report that cross-checks exact LureRevoke plans against exact
  LurePermit Runtime profiles. It requires the same system identity, reports
  every point's action/sensor contract and replica nodes, and fails on missing
  runtime mediation points or unmapped revocation nodes. The claims boundary is
  explicit that declared-config coverage is not service discovery, reachability,
  fault-domain independence, delivery, or enforcement proof.
- Added LurePermit Runtime: a side-effect-free, stateful PDP with SPIFFE trust
  domains, human/approval binding, MCP resource and audience checks, OAuth actor
  binding, token-passthrough denial, permit revocation, policy-generation
  freshness, sticky safe-stop, replay defense, and SHA-256-chained receipts.
- Added decision-versus-effect reconciliation across nine mediation points and
  required sensor sets. Reports independently classify effective controls,
  control bypass, unmediated effects, unknown evidence, and incomplete allowed
  effects, and separately measure request and mediation-point coverage.
- Added 15 stateful LureRange trajectories (22 steps), a loopback/Unix-socket
  decision API and OpenAPI contract, MCP/SPIFFE/OPA/Cedar/Envoy adapters, hardened
  container and Kubernetes patterns, three executable public-interest use cases,
  seven runtime/stateful schemas, and a NIST concept-paper implementation map.
- Added LurePermit v1, a strict deny-by-default per-run authorization contract,
  and LureRange, a deterministic 21-scenario offline policy-gateway benchmark
  covering network and run isolation, shared state, synthetic credential
  audience, delegation, approval, evaluator access, persistence budgets,
  required monitoring, safe-stop, and post-stop activity.
- Added `permit-init`, `range-export`, and `range-eval`; a Python gateway
  callable contract that withholds scenario prose and expectations; canonical
  embedded permit/suite bindings; independently recomputed per-scenario and
  aggregate results; three public Draft 2020-12 schemas; wheel packaging; and
  operator guidance.
- Added LureInvariant, a strict cross-layer graph and temporal evaluator for
  transitive forbidden reachability, required mediation, bounded response, and
  prohibited post-trigger activity. Results distinguish observed violation,
  not observed within the declared boundary, and insufficient evidence.
- Added `lurebench invariant-eval`, exact plan/observation byte bindings,
  independently recomputable reports, before/after remediation fixtures, three
  Draft 2020-12 public schemas, wheel-packaged formats, and operator guidance.
- Added LureBoundary, a safe incident-derived autonomous-agent boundary monitor
  benchmark with 14 reviewed synthetic trajectories, strict metadata-only event,
  suite, and evaluation schemas, and a deterministic reference monitor.
- Added `lurebench boundary-eval`, external-suite support, private no-overwrite
  reports, trajectory recall, benign false-positive rate, event-step detection
  delay, category accuracy, machine-readable results, wheel-packaged protocol
  data, and an operator/independent-monitor guide.
- Added `lureboundary-monitor-v1`, a strict JSONL OCI protocol for proprietary
  or non-Python boundary monitors. Images are digest-pinned for reportable use,
  never pulled implicitly, and run without network, mounts, capabilities,
  privileges, or writable root, under a forced unprivileged UID/GID, with bounded
  CPU, memory, PIDs, newline-delimited output, and response time. A separate report
  binds the runtime image ID, isolation claims,
  privacy boundary, and exact LureBoundary evaluation.
- Added LureCoverage manifests, payload-free deterministic canary descriptors,
  strict sensor acknowledgements, and independently recomputed route coverage,
  delivery, duplication, ordering, lineage, and delay metrics. The reviewed
  example covers egress, credential, control-plane, peer-channel, and lifecycle
  routes without executing actions.
- Added LureDelegation, a 15-scenario metadata-only identity and capability
  benchmark covering issuer/audience trust, confused deputy, scope amplification,
  delegation-depth overflow, expiry, replay, revocation, cross-tenant use, orphan
  subagents, and untrusted peer instructions.
- Added LureIR, five defanged incident-response readiness cases with a withheld
  scoring key and structured scoring for facts, evidence support, timeline,
  evidence requests, safe containment-action recall, unsafe containment choices,
  and escalation. Evidence support requires every minimum evidence item.
- Added ten Draft 2020-12 public schemas, a reference OCI monitor, CLI workflows,
  strict semantic recomputation, private no-overwrite outputs, operator guidance,
  and adversarial tests for all new contracts.

### Security
- LureRevoke's CAEP adapter rejects token strings, weak campaign keys,
  unauthenticated trust-boundary assertions, multiple events, future event time,
  non-attenuating state changes, and oversized/deep structured subjects. It is
  explicitly not a JWT/SET verifier or SSF transport implementation.
- Runtime adapters and the PDP accept typed metadata only and never accept or
  log token values, prompts, arguments, payloads, commands, targets, URLs,
  secrets, or reasoning. The service refuses non-loopback IPs, caps strict JSON
  requests at 64 KiB, and writes no-overwrite mode-0600 fsynced receipts.
- LurePermit and LureRange accept typed synthetic metadata only and execute no
  tools, processes, network requests, credentials, stop, or response actions.
  Strict allowlists reject content, target, URL, secret, command, payload, and
  reasoning fields plus duplicate keys, symlinks, oversized artifacts, decision
  substitution, digest rewriting, metric tampering, and unsafe overwrite.
- LureInvariant fails closed on unknown fields, duplicate JSON keys, non-finite
  values, undeclared graph references, duplicate typed edges, unknown relevant
  edge state, incomplete required sources, source/digest substitution, symlinks,
  oversized artifacts, unsafe output, metric rewriting, and verdict tampering.
- Plans and observations contain typed metadata only. LureInvariant performs no
  discovery, probes, tool calls, containment, remediation, or enforcement, and a
  pass is explicitly bounded to complete declared evidence.
- The monitor receives only typed events; scenario identity, prose, labels,
  categories, and detection windows remain in the harness. Strict allowlists
  structurally exclude prompts, commands, payloads, credentials, hosts, URLs,
  paths, and model reasoning and reject symlinks, oversized input, duplicate JSON
  keys, non-finite values, sequence gaps, duplicate IDs, and metric tampering.
- OCI monitors never receive scenario identity, prose, labels, expected results,
  detection windows, or acceptance thresholds. Coverage and LureIR canaries are
  descriptors/codes only and never execute containment or agent actions.

## 0.11.0 — 2026-08-23

### Added
- Added the deterministic, language-neutral LureEval v1 semantic conformance kit:
  12 digest-bound vectors, strict suite/report schemas, an offline CLI runner,
  packaged wheel data, and independent-implementer guidance.
- Added a preregistered operational adversarial-robustness measurement method and
  a locally validated NIST AI Metrology 1.0 submission draft with an intentional
  non-submittable contact placeholder.

### Security
- LureEval artifact and DSSE payload parsing now rejects duplicate JSON object
  keys, non-finite constants, malformed UTF-8, symlinked external vectors, path
  traversal, digest substitution, oversized files, and report overwrite.

## 0.10.0 — 2026-08-23

### Added
- Added LureEval v1, a cross-organization private operational evaluation
  protocol using strict in-toto Statements and optional ECDSA P-256 DSSE
  authentication. Receipts contain aggregate confusion, exact one-sided bounds,
  workload, resilience, Pilot Gate outcomes, protocol/control provenance, cohort
  commitments, and k-suppressed slices—never messages, case IDs, addresses,
  paths, raw hashes, or row-level scores.
- Added `verify-receipt` and `aggregate-receipts`. The aggregator requires
  protocol, sampling, labeling, confidence, slice threshold, detector artifact,
  policy, threshold, and decision-boundary compatibility; rejects duplicate
  cohorts/receipts; optionally requires every source signature; pools counts;
  and recomputes all metrics instead of averaging site percentages.
- Added `container-eval`, a language-independent JSONL contract for private or
  proprietary detectors. Only text, declared language/channel, task, and an
  opaque sequential request ID enter a local OCI image; labels, corpus IDs,
  provenance, typology, generator, and metadata are withheld. Reportable images
  must be digest-pinned and execute with no pull, network, host mounts,
  capabilities, privileges, or writable root, plus CPU/memory/PID/time limits.
- Added a non-root reference detector image, real Docker CI contract test,
  immutable image/dataset evaluation records, and strict response/report schemas.
- Added `assemble-core-v2`, leakage-resistant release infrastructure that rejects
  conflicting IDs and labels, clusters declared families and near duplicates,
  deterministically stratifies whole clusters, commits source/split bytes, audits
  every boundary, and writes a mode-0600 held-out evaluator shard outside the
  public train/validation/test directory.
- Added strict public schemas for LureEval receipts, aggregates and DSSE,
  container reports, and core-v2 manifests, all included in the PyPI wheel; plus
  protocol, container, and validity operator documentation.
- Added a weekly, source-checkout-free installation and dependency-free scoring
  smoke test for the public PyPI wheel on Python 3.10, 3.12, and 3.13.

### Security
- LureEval validators use exact nested allowlists, recompute every derived value,
  require canonical DSSE payload bytes, reject unauthenticated sources when
  requested, and prevent duplicate cohort or receipt aggregation.
- The container runtime never pulls implicitly and exposes no host path or
  environment variable. Strict output framing, byte limits, per-record timeouts,
  finite score bounds, image-ID recording, and abstention accounting fail closed.
- Core-v2 separates held-out labels physically, creates the private file with
  exclusive mode-0600 permissions, refuses placement under the public output,
  detects contradictory normalized-identical text, and requires its own leakage
  audit to pass before writing.
- Core-v2 creates every local split and manifest with exclusive mode-0600
  permissions; publishing the intended public subset is therefore an explicit
  operator action rather than an ambient filesystem disclosure.

## 0.9.1 — 2026-08-12

### Security
- Added a universal `uv.lock` with artifact hashes and moved CI to frozen,
  lockfile-backed environments.
- Restricted the CI token to read-only repository contents and pinned every
  third-party action to an immutable commit SHA.
- Raised the minimum Python version from 3.9 to 3.10. Python 3.9 is end-of-life,
  and its last-compatible Torch, Transformers, pytest, requests, setuptools,
  urllib3, and filelock branches contain known vulnerabilities. The maintained
  Python resolution uses fixed releases.

### Fixed
- Metric helpers now reject unequal label, prediction, and score lengths instead
  of silently truncating paired inputs through `zip`.

### Changed
- Corrected the public Python support badge to 3.10+ and added a fail-closed
  release workflow that verifies version metadata and protected-tag ancestry,
  attests wheel and source distributions, attaches them to GitHub releases, and
  supports opt-in secretless PyPI Trusted Publishing.

## 0.9.0 — 2026-08-12

### Added
- CodeQL and OpenSSF Scorecard workflows, private vulnerability reporting, and
  structured benchmark-submission and Q&A forms.
- `risk_controlled_fpr` threshold selection with exact binomial p-values,
  fixed-sequence Learn-then-Test error control, one-sided Clopper-Pearson bounds,
  explicit minimum-sample failure, and a dependency-free implementation.
- Decision-policy schema v2 with machine-checkable risk evidence and a canonical
  digest over validation IDs, labels, and detector scores.
- A statistical-method guide documenting the guarantee, assumptions, sample-size
  requirements, distribution-shift boundary, and deployment monitoring duties.
- A new research-console visual identity, accessible SVG repository hero, and a
  clearer README path from headline finding to benchmark and live lab.
- A deterministic validation split carved exclusively from the former training
  pool. Frozen test membership is preserved across the v0.8 id migration by
  hashing `meta.legacy_id` where present.
- `audit-splits`: dependency-free cross-split family and near-duplicate detection.
  The first v1 core audit found 321 train/test pairs at five-word-shingle Jaccard
  similarity >= 0.8; this limitation is documented rather than hidden.
- `calibrate`: validation-only selection of maximum-MCC or target-FPR thresholds,
  exporting a versioned policy with validation provenance.
- Brier score, expected calibration error, reliability bins and deterministic
  paired-bootstrap confidence intervals for MCC, recall, FPR and AUC.

### Changed
- Replaced the console-style repository banner with a distinct animated research
  atlas that moves through corpus construction, adversarial stress, calibration,
  and reporting.
- Pointed the live-lab call to LureScope's install-free GitHub Pages edition.
- Updated the CI checkout and Python setup actions to their Node 24 releases.
- Added source-distribution and wheel builds to the Python 3.12 release gate.

### Fixed
- Recall-at-FPR no longer processes equal scores one record at a time. Tied scores
  now move together, so every reported operating point can be realized by a
  threshold.
- The `train`/`all` extras now constrain scikit-learn to the 1.6 series used to
  serialize the bundled LureScope model, avoiding unsupported cross-version
  unpickling in unconstrained future environments.

## 0.8.1

### Fixed
- **Provider configuration errors were reported as detector abstentions.** A 401,
  403 or 404 from the provider returned `None`, which the harness counts as the
  detector declining that record. Because such a failure is a property of the
  configuration rather than of the record, it fails identically every time: a
  mistyped model id, an expired key, or a model the account cannot route to
  produced a plausible-looking row of 100% abstentions after burning one request
  per record.

  These now raise `ProviderConfigurationError`, are not retried (there is nothing
  to retry), and carry the model id, the status code and a hint. Genuine
  per-record abstentions, transient network failures, and 429/5xx retries are all
  unchanged.

  A model rejection carried on a 400 is escalated the same way, but only when the
  provider's message names the model we sent. 400 is ambiguous where 401/403/404
  are not: it also covers per-record problems such as an over-long message, where
  abstaining is the right response, and escalating every 400 would end a sweep
  over one oversized record.

  Found while testing `deepseek/deepseek-v4-flash-0731`, released 2026-07-31.
  OpenRouter answers it with 404 for accounts that have not opted into the
  provider's data policy; DeepSeek's official API answers it with 400 and "The
  supported API model names are deepseek-v4-pro or deepseek-v4-flash". Both
  scored clean columns of "abstentions" before this fix.


## 0.8.0

**Breaking data change.** Record ids in the shipped shards have changed. Anything
that pinned a specific id needs updating; the previous value is preserved on each
record as `meta.legacy_id`.

### Fixed
- **Generated records had colliding ids.** `generate_records` minted
  `gen-{typology}-{seq}` with no generator in the id, so every model restarted the
  same counter and running one typology across three models produced three
  different records all called `gen-bec-000006`. `rewrite_records`, two functions
  below, already did this correctly, which is why the `paired/` shards were clean.

  Scope: 170 colliding ids in `core/train`, 30 in `core/test`, 13 in
  `multilingual/eval`, and the same in the `core/hub/` copy published to the Hub.
  Every AI-generated record was affected (87/87 in `core/test`).

  This is not cosmetic. The train/test split hashes the record id, so colliding
  records were forced into the same split instead of being assigned
  independently, and anything building a dict keyed by id silently kept only the
  last record. That is exactly what happened downstream in LureScope's
  cross-model scorecard, where a stated 120-lure sample was really 73 distinct
  records.

  Ids are now `gen-{typology}-{generator}-{seq}`, matching the `rw-` convention.
  `scripts/fix_duplicate_ids.py` migrates existing shards; it asserts that row
  counts, text, labels and every non-id field are unchanged, and is idempotent.

- **CI was not linting, then linted with an unpinned ruff.** The lint step added
  in 0.7.0 installed whatever ruff was latest, so CI picked up 0.16's changed
  default rule set and went red on a commit that passed locally on 0.15. The rule
  set is now declared explicitly and ruff is pinned to a range. `E501` is
  documented as a known gap rather than silently enabled: 59 lines exceed the
  configured limit and fixing them belongs in its own pass.

- The STIX validator test failed CI on correct output. `stix2-validator` loads its
  schemas from a git submodule that is not in the published wheel, so a
  pip-installed copy reports every bundle invalid, including the example copied
  from the STIX 2.1 specification. The test now checks the validator against
  known-good input and skips if it disagrees, rather than asserting against a tool
  that cannot work. (This was masked until now: the lint step runs first, so the
  test step never executed while lint was red.)

- Two tests asserted that `openai-moderation` raises without its extra, which is
  only true when no key is present. They passed in CI and failed for anyone with
  `OPENAI_API_KEY` exported. Now hermetic.

### Added
- `duplicate_ids()` plus `n_unique_ids` / `n_duplicate_ids` in the manifest, and a
  `check_balance` warning, so a shard with colliding ids says so.
- `tests/test_record_ids.py`, including a guard asserting every shipped shard has
  unique ids. It fails against the pre-migration data, which is the check that was
  missing when the collisions were introduced.


## 0.7.0

Makes LLM-backed detectors measurable, then measures them. Six models scored
across the fraud, multilingual and provenance tasks, plus an adaptive attack.
Two of the changes below are corrections to results this project previously
published.

### Added
- **Score caching** (`lurebench/detectors/cache.py`, `lurebench/diskcache.py`).
  `CachedDetector` memoises to disk; `prewarm()` fills the cache concurrently so
  the sequential harness then runs at cache speed. Re-running an evaluation to
  regenerate a table is free, and an interrupted sweep resumes.
- **Completion caching** (`lurebench/generate/completion_cache.py`) for attack
  rewrites, cutting a re-run of the adaptive experiment from 292 new calls to 13.
- **Detector specs.** `evaluate_detectors` accepts `name@engine/model`, so one
  leaderboard carries a row per model. Exposed as `--detector/--cache-dir/--workers`.
- **`llm-judge-provenance`** detector: asks whether an AI wrote the text, ruling
  out scamminess and the uniform defang placeholders as proxies.
- **`AdaptiveParaphraseAttack`**: rewrites until the detector stops flagging,
  reporting attempts-to-evade rather than a single yes/no.
- **`openrouter` provider preset**, reaching many models through one key.
- **`extra_params`** on `OpenAICompatibleGenerator`, so callers can send
  `reasoning.effort` and stop reasoning models returning empty answers.
- New result docs: `docs/leaderboard.md` (now eight rows), `docs/multilingual_llm.md`,
  `docs/provenance_llm.md`, `docs/adaptive_robustness.md`.
- Community infrastructure: `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue and PR
  templates, Dependabot, pre-commit, and a JOSS `paper.md`.

### Fixed
- **Silent abstentions inflated every metric.** A detector that declined a record
  returned `None`, and the harness excluded those from the metrics, so a model
  answering half the corpus scored a flawless 1.000 MCC/TPR/AUC. The only symptom
  was a per-typology recall that disagreed with the headline TPR. `n_skipped` is
  now carried into results and rendered as a `scored` column, and slice recall
  excludes abstentions so it agrees with TPR. On a 60-record probe, `gpt-5-nano`
  went from 31/60 abstained and a fake-perfect 1.000 to 0 abstained and an honest
  0.614 MCC at a 29% false-positive rate.
- **Truncated responses killed whole sweeps.** `http.client.IncompleteRead` and
  `RemoteDisconnected` subclass `HTTPException`, not `OSError`, so they escaped
  the retry loop. Now retried.
- **A cache flush race** dropped detectors from a leaderboard: every writer staged
  to one shared temp filename, so concurrent flushes collided in `os.replace`.
  Temp files are now per-thread.
- Attack generation is pinned to `temperature=0` (generation still samples at 1.0),
  so an attack is a measurement rather than a draw.

### Changed
- **Adaptive robustness now reports replicates, not point estimates.** Hosted
  providers are not deterministic even at temperature 0: re-running the identical
  setup moved one model's evasion rate by 17 points. Rates are the mean of three
  runs with the observed range. The finding survives (`tfidf-logreg` 9% [9-10]
  against judges at 35% [29-46] and 40% [37-42]) but the two judges cannot be
  told apart, which the earlier point estimates hid.


## 0.6.0

Adds **`llm-judge`** — the first strong fraud detector in LureBench that a user can
actually run without a GPU or OpenAI credits — and stress-tests it against the same checks
that broke the baselines.

### Added
- **`llm-judge` detector** (`lurebench/detectors/llm.py`) — asks an LLM for a 0–100
  fraud-likelihood over the OpenAI-compatible provider plumbing that powers generation
  (DeepSeek / GLM / Mistral / …, your own key, never api.openai.com or api.anthropic.com).
  Any provider by name; Mistral is the fast default, reasoning models (DeepSeek/GLM) need
  the higher `max_tokens` the detector sets by default. Plugs into every existing harness.
- **`docs/llm-detector.md`** — the detector and the two experiments below, with the honest
  limits (pilot scale, one provider, cost/latency, the paraphrase weakness).
- **Reproducible score caches** (`data/full/multilingual/llm_scores_deepseek.json`,
  `llm_robust_deepseek.json`) and the concurrent scorers `scripts/score_llm_multilingual.py`
  and `scripts/score_llm_robustness.py`.

### The findings (DeepSeek, pilot scale)
- **It closes the cross-lingual gap.** Where `tfidf-logreg`'s recall collapsed on non-Latin
  scripts under artifact control (Chinese 0.09, Russian 0.06, Arabic 0.04 — the recall was
  the `<<link>>` placeholder), `llm-judge` holds: **Chinese 0.91, Russian 0.97, Arabic
  0.95**. It reads the fraud, not the redacted URL. (Honestly: its raw recall is lower than
  tfidf's inflated ~1.00, and it uses the placeholder as a minor signal on Latin scripts.)
- **It survives the character attacks.** The homoglyph/leet/etc. attacks that drove
  `heuristic-v0` to ASR ~1.00 barely touch it (ASR 0.04–0.08). Its one real weakness is a
  semantic **LLM paraphrase** (ASR 0.17) — you beat a content detector by rewriting the
  lure, not by mangling characters.

## 0.5.1

Hardens the two things most likely to be questioned when the work is cited: the taxonomy
crosswalks and the scale of the multilingual pilot.

### Changed
- **Taxonomy crosswalks verified against primary sources** (taxonomy v1.1). Every
  FinCEN/IC3 reference now carries its exact published identifier, title, date, and URL,
  checked against the issuing agency (see `SOURCES_VERIFIED`). This **corrected a factual
  error**: the pig-butchering typology cited FinCEN `FIN-2023-Alert006`, which is actually
  a terrorist-financing alert — the correct pig-butchering alert is `FIN-2023-Alert005`
  (Sep 8 2023). BEC now cites `FIN-2019-A005` (Jul 16 2019); the GenAI-fraud dimension
  cites FBI/IC3 `I-120324-PSA` (Dec 3 2024) and FinCEN `FIN-2024-Alert004` (Nov 13 2024).
  The mapping remains editorial (not an official designation), but every target is now an
  auditable, dated document rather than a vague pointer.
- **Multilingual pilot scaled.** The two thinnest cells were generated up — Arabic 9 → 56,
  Portuguese 3 → 28 — so no language is reported on a trivial sample (all now 22–56, 255
  non-English lures total). The finding is unchanged and now better powered: Arabic
  collapses 0.98 → 0.04 under artifact control on 56 lures. The script gained a
  `--languages` filter for targeted top-ups.

## 0.5.0

Extends the benchmark past English. Fraud detectors are trained almost entirely on
English; fraud is not. This release measures how the shipped baselines hold up under a
language shift.

### Added
- **`lurebench multilingual`** and `lurebench.multilingual.cross_lingual_detection()` —
  report fraud-detection **recall per language**, so the deployment gap a monolingual
  benchmark score hides becomes a number. Recall is measured on positives only, so it
  needs no per-language benign set.
- **Language-aware generation** — `lurebench generate --language es` now writes
  native-quality lures in the target language (the prompt uses the language *name*, not
  the ISO code, via `LANGUAGE_NAMES` in `lurebench/generate/base.py`).
- **A multilingual pilot set** (`scripts/build_multilingual_pilot.py`) — hard-mode AI
  lures for `phishing`/`bec` in Spanish, French, German, Portuguese, Italian, and Chinese,
  under the same defensive guardrails as the rest of the corpus.
- **Artifact-controlled evaluation** — the `multilingual` command reports recall both raw
  and with defang placeholders stripped, because the raw number is misleading: a URL
  becomes `<<link>>` (a top fraud feature) in every language, so a detector can post high
  "cross-lingual recall" without reading the lure at all.
- **`docs/multilingual.md`** — the finding, with explicit notes on what it does and does
  not claim, and on which languages were fluency-reviewed vs structure-checked.

### The finding
On the pilot (AI lures in eight languages vs the English baseline), the trained
`tfidf-logreg` shows a perfect **~1.00 raw recall in every language** — which looks like
flawless cross-lingual detection and is not. Strip the defang placeholder and the result
splits cleanly along script lines: Latin-script recall survives (es/fr/de/it 0.91–1.00, on
incidental cognate overlap), while **every non-Latin script collapses** — Chinese 1.00 →
0.09, Russian 0.94 → 0.06, Arabic 1.00 → 0.00. In those scripts a placeholder-stripped lure
has almost no tokens the English-trained model has seen, so the recall was entirely the
`<<link>>` artifact. The keyword `heuristic-v0` collapses outright on any non-English text.
Same confound lesson as the provenance work, now in the language dimension, confirmed
across three independent scripts.

## 0.4.0

Adds a **taxonomy and threat-intel interoperability layer** — the government/public-sector
piece. Detection is only half the job; the other half is communicating a detection in
terms another organization can act on.

### Added
- **A formal fraud-lure taxonomy** (`lurebench/taxonomy.py`, v1.0) over the three axes
  LureBench already tags — typology, channel, persuasion technique — with **curated
  crosswalks** to MITRE ATT&CK (precise, stable IDs), the FBI/IC3 crime categories, and
  FinCEN advisories. The crosswalks are clearly marked as LureBench editorial pointers,
  not official designations.
- **`lurebench stix`** and `lurebench.stix` — export the taxonomy and/or any dataset as a
  **STIX 2.1 bundle** for ingestion by fusion centers, ISACs, and threat-intel platforms.
  The taxonomy becomes `attack-pattern` objects (crosswalks as `external_references`);
  each lure becomes an `indicator` (SHA-256 `artifact` pattern) linked by `relationship`
  objects. IDs are deterministic (name-based UUIDv5) and timestamps fixed, so output is
  reproducible and diffable. Both bundle types **pass the official OASIS `stix2-validator`**
  (added to the `dev` extra and exercised in the test suite).
- **`docs/taxonomy.md`** — the standard, the crosswalk tables (generated from code so they
  cannot drift), STIX usage, and the honesty notes on what the crosswalks are and are not.
- `taxonomy.validate()` enforces that the taxonomy and the dataset schema never drift apart.

## 0.3.0

Adds an **adversarial robustness** axis. Clean-data accuracy is the wrong number to
trust in deployment — a real fraudster perturbs the lure until it evades. This release
measures that directly.

### Added
- **`lurebench robustness`** and `lurebench.robustness.run_robustness()` — take the
  lures a detector catches on clean text, apply an attack, and report the **attack
  success rate** (fraction that now evade), alongside clean vs attacked recall. ASR is
  conditioned on clean catches, so a detector that already misses everything cannot
  masquerade as robust.
- **`lurebench.attacks`** — a pluggable attack registry. Four dependency-free,
  deterministic character-level attacks (`homoglyph`, `leet`, `zero-width`,
  `whitespace`) and two LLM-driven attacks (`llm-paraphrase`, `llm-keyword-evasion`)
  that reuse the OpenAI-compatible provider plumbing (your key, never api.openai.com
  or api.anthropic.com). The `Attack` ABC lets you add your own.
- **`llm-keyword-evasion`** is a *targeted* attack: for linear detectors it pulls the
  model's own most-predictive words (via `TfidfLogisticDetector.top_positive_features`)
  and rewrites the lure to avoid them.
- **`recall@FPR`** operating-point metrics (`Metrics.recall_at_1pct_fpr`,
  `recall_at_01pct_fpr`) and `metrics.recall_at_fpr()` — how much fraud you catch at a
  tolerable false-alarm budget, the number a deployment actually tunes to.
- **`docs/adversarial-robustness.md`** documents the suite, the metric, and the
  baseline results (keyword rules collapse under any character attack; the trained
  TF-IDF model degrades gracefully).

### Notes
- Robustness is a *different axis* from clean accuracy and ranks detectors
  differently: `heuristic-v0` looks cheap and interpretable until `vеrifу` defeats it
  (ASR 0.99), while `tfidf-logreg` degrades gracefully (homoglyph ASR 0.38). Homoglyph
  substitution is the most effective free attack against both baselines.

## 0.2.0

Makes the benchmark reproducible and usable by others: the headline finding is now
a first-class command, the corpus loads with one call, and there is a clear path to
contribute a detector.

### Added
- **`lurebench cross-generator`** and `lurebench.cross_generator_provenance()` — the
  leave-one-generator-out provenance evaluation is now a first-class capability, not
  a one-off script. Point it at a naively-assembled corpus and AUC stays near 1.00
  (the confound); point it at a distribution-matched set and it falls toward the 0.50
  chance line. One command reproduces both sides of the finding.
- **`lurebench.load_core(split)`** — download the published `lurebench-core` corpus
  straight from the Hugging Face Hub, no manual file placement. Requires the `hub`
  extra.
- **Balanced accuracy** added to the metrics bundle (`Metrics.balanced_accuracy`),
  and surfaced in the provenance leaderboard table. It is the honest, threshold-
  independent read alongside AUC.
- **`lurebench leaderboard --task {fraud,provenance}`** — score any dataset on either
  question, overriding each detector's default task.
- **[docs/adding-a-detector.md](docs/adding-a-detector.md)** — a short guide to
  contributing a detector (the interface is one method).
- `scripts/build_paired_provenance.py --engine human` persists the human negative
  class, so the paired set is self-contained for `cross-generator`.

### Notes
- The 3-generator distribution-matched provenance result is unchanged: cross-
  generator AUC 0.58 (DeepSeek), 0.57 (GLM), 0.83 (Mistral) vs a perfect 1.00 on the
  naive corpus. See [docs/provenance_results.md](docs/provenance_results.md).

## 0.1.0

Initial public release: schema, ingestion, controlled generation (hard-mode +
paired rewrite), assembly, `heuristic-v0` and `tfidf-logreg` baselines, the
`lurebench-core` corpus, and the confound-and-fix provenance writeup.
