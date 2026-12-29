<div align="center">

<img src="docs/assets/lurebench-atlas.gif" width="100%" alt="Animated LureBench research atlas moving from corpus construction through adversarial stress, calibration, and reporting.">

### The adversarial benchmark for AI-generated fraud

One schema. Three evaluation regimes. Honest answers about what survives deployment.

[![CI](https://github.com/immu4989/lurebench/actions/workflows/ci.yml/badge.svg)](https://github.com/immu4989/lurebench/actions/workflows/ci.yml)
[![PyPI install](https://github.com/immu4989/lurebench/actions/workflows/pypi-smoke.yml/badge.svg)](https://github.com/immu4989/lurebench/actions/workflows/pypi-smoke.yml)
[![PyPI](https://img.shields.io/pypi/v/lurebench?color=2a78d6)](https://pypi.org/project/lurebench/)
![Version](https://img.shields.io/badge/version-0.11.0-57f2c1)
![License](https://img.shields.io/badge/license-Apache_2.0-2a78d6)
![Python](https://img.shields.io/badge/python-3.11%2B-1baf7a)
![Generators](https://img.shields.io/badge/generators-DeepSeek_·_GLM_·_Mistral-eda100)
![LureEval conformance](https://img.shields.io/badge/LureEval_conformance-12%2F12-1baf7a)

<details>
<summary>Advanced assurance profiles</summary>

![LureBoundary](https://img.shields.io/badge/LureBoundary-14_safe_trajectories-7b61ff)
![LureInvariant](https://img.shields.io/badge/LureInvariant-graph_·_temporal_·_tri--state-7b61ff)
![LurePermit](https://img.shields.io/badge/LurePermit-21_offline_·_15_stateful-7b61ff)
![LureIdentity](https://img.shields.io/badge/LureIdentity-9_points_·_279_probes-7b61ff)
![LureArtifact](https://img.shields.io/badge/LureArtifact-model_·_image_·_policy_·_AI--BOM-7b61ff)
![LureRecall](https://img.shields.io/badge/LureRecall-transitive_blast_radius_·_recovery-7b61ff)
![LureAttest](https://img.shields.io/badge/LureAttest-DSSE_·_SLSA_expectations-7b61ff)
![LureBOM Twin](https://img.shields.io/badge/LureBOM_Twin-SPDX_3.0.1_↔_CycloneDX_1.7-7b61ff)
![LureChannel](https://img.shields.io/badge/LureChannel-cross--run_canary_flows-7b61ff)
![LureMandate](https://img.shields.io/badge/LureMandate-exact_approval_·_dual_control_·_anti--replay-7b61ff)
![Agent assurance](https://img.shields.io/badge/agent_assurance-OCI_·_coverage_·_delegation_·_IR-7b61ff)

</details>

![Status](https://img.shields.io/badge/status-research_pilot-e34948)
[![Code of Conduct](https://img.shields.io/badge/code%20of%20conduct-Contributor%20Covenant-5c6470)](CODE_OF_CONDUCT.md)
[![Security policy](https://img.shields.io/badge/security-policy-5c6470)](SECURITY.md)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21631777.svg)](https://doi.org/10.5281/zenodo.21631777)

</div>

## Start with your problem

**Offline command finder (unreleased).** Try `lurebench commands --find "audit missed fraud"`
or `lurebench commands --find calibration`, then `lurebench audit-bound --help`.
Search lists matching commands; it never runs one. Use keywords, not
private data. Use `lurebench commands --json` for the full index.

| What you need | Start here |
|---|---|
| Compare predictions from your private detector, without sharing messages or calling a provider | [Bring your own predictions — offline tutorial](docs/EXTERNAL_PREDICTIONS.md) **(unreleased)** |
| Run a baseline benchmark without API keys | [Quickstart](#quickstart) |
| Could a policy miss fewer fraudulent payments but affect more legitimate ones? | Compare [counts and face value](docs/PAYMENT_EXPOSURE.md) and [legitimate referrals at a fixed miss count](docs/PAYMENT_BURDEN.md) **(unreleased)** |
| How much did the review resolve? | [Estimate the benefit of a fixed budget](docs/PAYMENT_REVIEW.md), then [check outcomes without payment IDs](docs/PAYMENT_FOLLOWUP.md) **(unreleased)** |
| Which pilot reports or timings are missing? | [Count every planned attempt and make a private follow-up list](docs/PILOT_REPLICATION.md), keeping failures in the denominator **(unreleased)** |
| Can a second reviewer catch an omitted failure? | [Try one offline command](docs/PILOT_REVIEW.md#try-it-now-without-preparing-any-files) to replay a private handoff and [check it against intake](docs/PILOT_INTAKE.md) **(unreleased)** |
| Was the new version easier to verify? | [Match the same assignments across two revisions](docs/PILOT_COMPARISON.md) and count gains, regressions and unknowns separately **(unreleased)** |
| Plan a random spot check and bound missed fraud in one fixed queue, including unresolved reviews | [Finite-population audit](docs/FINITE_AUDIT.md) **(unreleased)** |
| Check how many legitimate cases could be referred and how much fraud could be missed | [Referral metrics and an offline worksheet example](docs/ROUTING_BOUNDS.md) **(unreleased)** |
| Did reviews finish on time? Only have arrivals and closure counts? | [Bound deadline misses without case IDs](docs/REVIEW_DELAY.md) **(unreleased)** |
| Was work already waiting when the measurement started? | [Separate inherited overdue work from newly missed deadlines](docs/REVIEW_WINDOW.md) **(unreleased)** |
| Do two reporting periods fit together? | [Check the boundary and restore early completions](docs/REVIEW_ROLLOVER.md) **(unreleased)** |
| How many extra review slots would meet every deadline? | [Find the minimum or identify an overloaded period](docs/REVIEW_PLAN.md) **(unreleased)** |
| How long can reviews stop before a deadline slips? | [Compare committed and standby capacity for every outage start](docs/REVIEW_CONTINUITY.md) **(unreleased)** |
| How many unexpected cases can the queue absorb? | [Find the safe total even if arrival times are unknown](docs/REVIEW_HEADROOM.md) **(unreleased)** |
| What if staff must be booked before demand is known? | [Reserve the fewest slots for a chosen number of extra cases](docs/REVIEW_RESERVE.md) **(unreleased)** |
| Compare two policies without relabeling all unchanged cases | [Same queue size, different cases](docs/REFERRAL_SHIFT.md) **(unreleased)** |
| Budget reviews to meet a precision target even with unresolved cases | [Plan a paired audit](docs/REFERRAL_SHIFT.md#how-much-review-time-should-we-budget) **(unreleased)** |
| Combine regional audits when offices review different fractions of their queues | [Simultaneous multi-site limits](docs/AUDIT_FAMILY.md) **(unreleased)** |
| Find the fewest reviews needed across offices with different staffing limits | [Plan the workload before drawing](docs/AUDIT_ALLOCATION.md) **(unreleased)** |
| Compare a model upgrade while retaining abstentions and related-message families | [Paired comparisons and grouped uncertainty](docs/PAIRED_COMPARISON.md) **(unreleased)** |
| Collect two separate reviews without exposing stored labels or the other person's decisions | [Private assignments, response merge and replay](docs/LABEL_ASSIGNMENTS.md) **(unreleased)** |
| Check whether disputed human labels could reverse an apparent model improvement | [Reference-label sensitivity — offline demo and exact replay](docs/LABEL_SENSITIVITY.md) **(unreleased)** |
| Compare false alarms and missed fraud when disputed labels change the class denominator | [Exact conditional rate bounds, missing classes and no-decisions](docs/LABEL_RATES.md) **(unreleased)** |
| Let an approved reviewer reproduce a disputed-label study offline | [Private eight-file bundle and synthetic demo](docs/LABEL_REVIEW_BUNDLE.md) **(unreleased)** |
| Test agent authorization boundaries | [Permit scenarios and limitations](docs/LUREPERMIT_LURERANGE.md) |
| Contribute a useful case or integration | [Research priorities and community roadmap](docs/COMMUNITY_RESEARCH_ROADMAP.md) |
| Keep synthetic development failures reproducible without mixing them into held-out splits | [Offline regression cases and contribution workflow](docs/COMMUNITY_RESEARCH_ROADMAP.md#development-regression-cases-unreleased) **(unreleased)** |
| See whether a candidate fixes known cases but breaks others | [Case-by-case regression change review](docs/COMMUNITY_RESEARCH_ROADMAP.md#compare-candidate-changes-without-cancelling-new-failures) **(unreleased)** |
| Review declared software dependencies and their relationships | [Checked lockfile SBOM projection and limits](docs/LOCK_SBOM.md) **(unreleased)** |
| Verify built wheel contents before installation | [Integrity gate, exact source checks and limitations](docs/WHEEL_INTEGRITY.md) **(unreleased)** |
| Build with a reviewed toolchain inventory | [Hash-pinned build environment and offline wheelhouse](docs/BUILD_ENVIRONMENT.md) **(unreleased)** |
| Audit runtime and build dependencies separately | [Exact advisory coverage and retained diagnostics](docs/DEPENDENCY_AUDIT.md) **(unreleased)** |
| Check for missing or incompatible transitive dependencies | [Review installed dependency chains offline](docs/DEPENDENCY_CLOSURE.md) **(unreleased)** |

The project is a **research pilot**, not a deployment-safety certificate. New
source-branch features are not included in the published PyPI 0.11.0 package.

<details>
<summary>Explore the complete assurance toolkit</summary>

<p align="center">
  <a href="#the-finding"><strong>See the finding</strong></a> ·
  <a href="#quickstart"><strong>Run the benchmark</strong></a> ·
  <a href="docs/LUREPERMIT_LURERANGE.md"><strong>Test an agent permit</strong></a> ·
  <a href="docs/RUNTIME_AGENT_AUTHORIZATION.md"><strong>Mediate agent actions</strong></a> ·
  <a href="docs/LUREREVOKE.md"><strong>Measure revocation convergence</strong></a> ·
  <a href="docs/LUREIDENTITY.md"><strong>Close identity authority paths</strong></a> ·
  <a href="docs/LUREARTIFACT.md"><strong>Authorize deployed AI artifacts</strong></a> ·
  <a href="docs/LURERECALL.md"><strong>Recall compromised artifacts</strong></a> ·
  <a href="docs/LUREATTEST.md"><strong>Authenticate provenance</strong></a> ·
  <a href="docs/LUREBOM.md"><strong>Reconcile AI-BOM twins</strong></a> ·
  <a href="docs/LURECHANNEL.md"><strong>Test cross-run isolation</strong></a> ·
  <a href="docs/LUREMANDATE.md"><strong>Verify transaction authority</strong></a> ·
  <a href="docs/MANDATE_GATEWAY_ADAPTER.md"><strong>Connect a test gateway</strong></a> ·
  <a href="docs/LUREINVARIANT.md"><strong>Evaluate system invariants</strong></a> ·
  <a href="https://immu4989.github.io/lurescope/"><strong>Open the LureScope browser lab ↗</strong></a>
</p>

</details>

---

**Unreleased hardening:** [migration and offline verification](docs/HARDENING_MIGRATION.md)
cover checkpoint intake, honest missing-score reporting, safer paid-call caches,
and faster calibration. These source-branch changes are not in PyPI 0.11.0.
[Latest local verification](docs/VERIFICATION_2026_11_30.md) records
the current checks, skipped coverage, and release boundaries.

[Portable offline core checks](docs/PORTABLE_CORE.md) exercise installed evidence
and cache paths across a configured Linux/macOS/Windows matrix. Actual runner
results, not an OS-independent package label, define the verified scope.

**Stricter provenance evaluation:** [unseen-lineage cross-generator protocol](docs/CROSS_GENERATOR_PROTOCOL.md)
holds out declared seed/rewrite families as well as generators. Historical
provenance figures used the legacy split and are not unseen-family estimates.

**Replay without paid calls:** [read-only cache replay and call admission limits](docs/CACHE_SAFETY.md)
reconstruct benchmark metrics without constructing a model/provider, report
missing cache coverage before evaluation, and bound new scoring callbacks.

**Already using Inspect?** The unreleased [probability bridge](docs/INSPECT_BRIDGE.md)
reuses a reference-tested, complete single-epoch export without rerunning a model.
It requires explicit probability semantics; generic correctness scores are rejected.
For repeated epochs, the separate [trial-grid importer](docs/INSPECT_BRIDGE.md#individual-epochs-into-a-trial-study)
preserves individual results and supported errors instead of importing averages.
[Compare repeated-trial case patterns](docs/REPEATED_TRIALS.md#compare-a-baseline-and-candidate-without-cancelling-changed-cases)
to see new failures and recoveries separately, even when aggregate accuracy is unchanged.
The optional [frequency-sensitive comparison](docs/REPEATED_TRIALS.md#detect-frequency-changes-within-already-failing-cases)
also exposes increased errors on already-failing cases, with explicit pending-work bounds.

**Evaluating an outside supplier?** A [label-withheld handoff](docs/LABEL_WITHHELD_HANDOFF.md)
separates approved message inputs from truth labels, private metadata and original
IDs, then strictly rejoins returned scores. It runs offline; exported message text
is **not redacted or anonymized** and needs separately approved handling.
The separate [repeated-trial handoff](docs/LABEL_WITHHELD_HANDOFF.md#repeated-trial-handoff)
keeps labels private while preserving every returned trial, error, abstention and pending slot.
The unreleased [operational group reports](docs/REPEATED_TRIALS.md#examine-operational-groups-without-dropping-difficult-cases)
retain missing metadata and empty expected groups so pooled results cannot hide coverage gaps.
[Compare those groups across runs](docs/REPEATED_TRIALS.md#compare-operational-groups-across-runs)
without cancelling newly worsened cases against recoveries or silently changing the cohort.

**Handing results to an approved reviewer?** The source-only
[private review bundle](docs/TRIAL_REVIEW_BUNDLE.md) retains every original input
and the exact group comparison for one-command offline replay after relocation.
It includes raw messages and labels; explicit acknowledgement and private handling
are required. This is not the label-withheld supplier handoff.

[Leakage-audit guarantees and limits](docs/LEAKAGE_AUDIT.md) explain exactly what
a clean split audit establishes, including empty-text and zero-threshold behavior.

**Comparing model upgrades?** [Paired cached comparison](docs/PAIRED_COMPARISON.md)
measures differences on the same messages, with abstention coverage and an exact
declared-lineage block test—without another model call. Related rewrites stay
together; lineage annotations still do not prove statistical independence.
For several planned alternatives, `compare-panel` adds Holm correction while
retaining unavailable tests in the declared comparison family.
`verify-panel` reproduces a saved report from local inputs and detects altered
fields without model calls. Matching a replay is not producer authentication.

**How much evidence comes from independent families?**
[Lineage-aware uncertainty](docs/CLUSTER_UNCERTAINTY.md) resamples whole declared
families from cached scores, retains abstentions, and reports unavailable or
conditional intervals explicitly. `verify-uncertainty` reproduces saved reports
without paid calls. Declared lineage does not itself prove independence.

Fraud detectors that score well on classic spam corpora fall apart on lures written by modern language models. LureBench measures that gap on a common footing: one schema, one harness, one leaderboard, across fraud typologies and generator families. It runs out of the box with no model downloads or API keys, and it ships baseline detectors from a keyword heuristic up to a trained classifier.

More than a corpus, it is a **method for building the corpus honestly**. Getting a credible answer to "can you detect AI-generated fraud?" turned out to require finding, and removing, a dataset confound that makes the problem look far easier than it is. That story is below.

<details>
<summary>Advanced capabilities and their evidence boundaries</summary>

> **New — test prevention and safe-stop, not only detection.**
> [LurePermit and LureRange](docs/LUREPERMIT_LURERANGE.md) provide a strict
> per-run authorization contract and 21 offline scenarios for direct/transitive
> egress, persistent shared state, cross-run access, credential audience, bounded
> delegation, approval gates, evaluator access, action/duration/failure budgets,
> missing sensors, and post-stop activity. Expectations are withheld from the
> policy engine. Requests are typed synthetic metadata and no action is executed.

> **New — reconcile runtime decisions with observed effects.**
> [LurePermit Runtime](docs/RUNTIME_AGENT_AUTHORIZATION.md) adds SPIFFE-bound
> request metadata, MCP/OAuth audience checks, token-passthrough denial,
> human-bound approvals, revocation and safe-stop, replay defense, hash-chained
> receipts, nine mediation points, independent sensor reconciliation, and 15
> stateful long-task/multi-agent trajectories. A local PDP and OPA, Cedar, Envoy,
> and MCP adapters execute no action; signed LureScope evidence remains explicit
> about sensor and enforcement limits.

> **New — measure how fast revocation reaches every agent gateway.**
> [LureRevoke](docs/LUREREVOKE.md) turns continuous-access attenuation into a
> reproducible distributed-systems benchmark: four OpenID CAEP event classes,
> four policy nodes, tampered and duplicate signal handling, pre-event and
> post-deadline access probes, delivery coverage, p95/max convergence,
> revocation bypass, and collateral denial. It uses relative timing and opaque
> synthetic subjects only; it does not create SETs or contact an identity
> provider, agent, policy engine, or network. A separate privacy adapter turns
> externally verified CAEP claims into campaign-keyed opaque commitments without
> placing raw subject or SET identifiers in benchmark artifacts.
> A strict campaign composer expands those projected events across an operator's
> declared policy-node topology, preregistered thresholds, and relative probe
> schedule without hand-authored probe gaps or live actions.
> A cross-control topology audit then fails closed when that plan omits any
> LurePermit Runtime mediation point or names nodes outside the runtime surface,
> preventing an incomplete node list from producing a misleading scope claim.
> A [body-free OpenTelemetry bridge](docs/LUREREVOKE_OPENTELEMETRY.md) projects
> two strict log event types into a source-bound run while rejecting log bodies,
> arbitrary attributes, topology drift, reused trace context, and inconsistent
> timing.

> **New — prove identity offboarding closes transitive agent authority.**
> [LureIdentity](docs/LUREIDENTITY.md) models group → human → agent → workload
> authority and recomputes the complete authorization cut caused by human
> deactivation, group removal, delegation revocation, and workload retirement.
> The reference suite exhaustively probes every preregistered cut at every node,
> preserves an unrelated workload as a collateral-denial control, measures
> propagation convergence and stale post-deadline allows, and rejects alternate
> authority paths. SCIM fields are an RFC 7643 metadata projection—not a SCIM
> endpoint, authentication, or interoperability claim. A fail-closed topology
> audit binds the exact plan to a LurePermit Runtime profile, requires all nine
> mediation points, and rejects undeclared points or workload SPIFFE trust
> domains outside the profile allowlist.

> **New — bind each authorized workload to its approved AI supply chain.**
> [LureArtifact](docs/LUREARTIFACT.md) compiles every active LureIdentity
> workload into exact per-node model, container, policy, AI-BOM, and SLSA
> provenance bindings. It detects substitutions, missing or duplicate
> deployments, SPIFFE drift, unapproved builders, unsafe model serialization,
> embedded code, and required remote code. The benchmark is offline and never
> fetches, opens, imports, executes, or deserializes artifact bytes; hashes and
> metadata equality do not claim content safety or builder trust.

> **New — turn an AI supply-chain incident into a measured recall.**
> [LureRecall](docs/LURERECALL.md) binds a normalized dependency DAG and
> VEX-like advisory to the exact LureArtifact plan, follows transitive
> `contains`/`depends_on`/`trained_on`/`fine_tuned_from` paths, and derives every
> affected artifact root, workload, node, replacement, and response probe.
> It measures advisory delivery, quarantine deadline, exact replacement
> recovery, and collateral disruption while treating `under_investigation` as
> fail-closed. It never parses or fetches source documents or artifact bytes;
> lineage, issuer, vulnerability, telemetry, and recovery authenticity remain
> external controls.

> **New — authenticate the provenance, then test what it says.**
> [LureAttest](docs/LUREATTEST.md) compiles every LureArtifact provenance claim
> into an exact signer–builder, subject, build-type, source-dependency, and
> external-parameter expectation. Missing coverage, unauthorized signer–builder
> mappings, and overclaimed SLSA policy levels fail closed. LureBench never
> opens a key or envelope; LureScope independently authenticates the real
> ECDSA P-256 DSSE payload bytes and evaluates the SLSA statement. This fixed-key
> profile does not claim Sigstore transparency or build-platform certification.

> **New — detect when two signed BOMs disagree about the same AI system.**
> [LureBOM Twin](docs/LUREBOM.md) reparses exact CycloneDX 1.7 and SPDX 3.0.1
> JSON-LD bytes, binds the primary document to LureArtifact, and compares an
> explicitly reviewed component map across SHA-256, Package URL, component
> class, and directed `dependsOn` edges. Missing, extra, ambiguous, or
> one-sided claims cannot become a quiet pass. Every richer field outside the
> common profile is listed as projection loss rather than silently treated as
> equivalent. This is bounded semantic reconciliation—not full schema
> conformance, issuer authentication, inventory completeness, or artifact safety.

> **New — test whether isolated agent runs can exchange information.**
> [LureChannel](docs/LURECHANNEL.md) preregisters allowed and denied
> cross-domain canary flows across shared services, network helpers, object
> stores, metadata services, and residual filesystems. It requires positive
> delivery controls and complete sensor windows, reports an observed forbidden
> or post-termination flow as `fail`, and reports missing negative-space
> evidence as `inconclusive`—never a quiet pass. Canaries are non-sensitive and
> digest-only; the evaluator executes no agent action or exploit and does not
> claim universal noninterference, containment, or safety.

> **New — prove a consequential action matched fresh, specific human authority.**
> [LureMandate](docs/LUREMANDATE.md) binds every approval to the exact tenant,
> run, agent, SPIFFE workload, requester, policy, action, resource, impact, and
> nonce; enforces distinct-role dual control, self-approval denial, TTLs, and
> one-time approval consumption; and detects split-action evasion with rolling
> requester- or tenant-scoped budgets. Its 16-case reference campaign includes
> four permitted controls and twelve correctly blocked authority failures. An
> observed effect after a required block is `fail`; unknown effect evidence is
> `inconclusive`. `mandate-statements` emits exact canonical approval payloads
> for LureScope's optional externally pinned P-256 DSSE authentication. That
> verifies submitted bytes and distinct signer keys—not directory identity,
> human comprehension, complete mediation, legal authority, or compliance.
> A strict body-free OpenTelemetry adapter reconstructs the same run from 67
> correlated intent, approval, decision, and outcome events while rejecting log
> bodies, free text, unknown attributes, and timestamp or trace rebinding.
> An answer-free black-box challenge also strips transaction decisions, reasons,
> expectations, and outcomes before a gateway test, binds a complete ordered
> submission to the canonical challenge, and independently scores exact
> decisions, invalid allows, collateral denials, and exercised guard coverage
> without trusting the submitted answers. Its separate 25-case exhaustive
> profile reaches all 21 v1 decision outcomes without changing the signed
> 16-case core evidence chain. A complementary 16-case binary orthogonal-array
> profile independently measures all 420 value combinations across every pair
> of 15 authority input factors and passes only when both pair coverage and
> gateway answers pass; it explicitly does not claim 3-way, production-domain,
> implementation-structure, or complete-mediation coverage.
> A third 40-case counterfactual profile places a valid control beside a mutant
> for every denial guard, verifies the exact semantic delta, and confirms that
> the gateway response changes appropriately. Eighteen pairs isolate one
> declared dimension; approval-count and replay pairs disclose their dependent
> multi-dimension changes. This is contract sensitivity evidence, not MC/DC.

For the unreleased authority tooling, start with `lurebench mandate-selftest`
to check seven packaged reference profiles and their tamper-rejection probes.
Then [connect a disposable test gateway](docs/MANDATE_GATEWAY_ADAPTER.md).
The [41-case shared-state campaign](docs/LUREMANDATE.md#shared-state-transitions)
tests replay persistence, budget scope, and rolling-window transitions. None
of these reference checks demonstrate that a production gateway is secure.

Before loading a local sharded checkpoint, use the unreleased
[`checkpoint-inspect` preflight](docs/CHECKPOINT_PREFLIGHT.md) to check bounded
Safetensors structure, shard paths, and hashes without importing a model
framework. A structural pass is not model safety or publisher authentication.

Source-branch evaluation also makes [missing detector outcomes explicit](docs/DETECTOR_OUTCOMES.md):
class-specific answer coverage, logical completion bounds, and inconclusive ASR
when attacked scores are unavailable. Leaderboard slices reuse the original
score snapshot rather than making additional detector calls.

> **New — test invariants that cross the model, tools, network, identity, and
> lifecycle boundary.** [LureInvariant](docs/LUREINVARIANT.md) evaluates typed
> transitive reachability, required mediation, bounded shutdown, and prohibited
> post-trigger activity from exact plan and observation bytes. Unknown edges and
> incomplete sources fail to `insufficient_evidence`; they never become a quiet
> pass. The before/after reference resolves four violations without weakening
> the invariant contract. No discovery, probe, agent action, or enforcement is
> executed.

> **New — thresholds with evidence, not just point estimates.** LureBench can now
> export a policy only when exact finite-sample tests support a requested
> population false-positive rate. A 1% target at 95% confidence fails closed with
> fewer than 299 benign validation examples even after zero false alarms. See
> [risk-controlled deployment policies](docs/RISK_CONTROL.md).

> **New — evaluate private detectors and private deployments.** The
> [isolated container contract](docs/CONTAINER_DETECTORS.md) benchmarks any
> language or proprietary detector without exposing labels or corpus metadata.
> [LureEval receipts](docs/LUREEVAL.md) carry signed, privacy-minimized aggregate
> operational evidence across organizations. Neither requires messages or
> row-level scores to leave their owner.

> **New — an executable interoperability contract.** The
> [LureEval conformance kit](docs/CONFORMANCE.md) gives any language or vendor 12
> digest-bound accept/reject vectors for strict JSON, privacy boundaries, schema
> enforcement, and metric recomputation. Install `lurebench==0.11.0` and run
> `lurebench conformance` offline; passing tests protocol behavior, not detector
> quality or compliance.

> **New — test the system boundary, not only the model response.**
> [LureBoundary](docs/AGENT_BOUNDARY_ASSURANCE.md) evaluates an autonomous-agent
> monitor on 14 safe, incident-derived trajectories covering transitive egress,
> cross-run signaling, credentials, evaluator awareness, privilege and
> control-plane changes, data staging, and post-stop activity. Ground truth and
> scenario prose are withheld from the monitor; the strict event schema has no
> fields for prompts, commands, payloads, credentials, hosts, URLs, or reasoning.
> `lurebench boundary-eval` reports recall, benign FPR, detection delay, and
> category accuracy. Passing is benchmark evidence—not proof of containment.

> **New — prove what the monitor could observe.** The
> [agent-assurance interoperability suite](docs/AGENT_ASSURANCE_INTEROP.md) adds
> a hardened, language-neutral OCI monitor protocol; LureCoverage canaries for
> telemetry loss, duplication, ordering, latency, and lineage; a 15-scenario
> identity/delegation graph benchmark; and LureIR's five defanged
> incident-response cases. Every contract is strict, metadata-only, and
> independently recomputable. None executes an agent action.

</details>

### Who it's for

| You are… | Use LureBench to… |
|---|---|
| **A security engineer / vendor** | Benchmark your fraud detector on a common footing, then stress-test it against attacks a real fraudster would run (`robustness`) before you trust its clean-data score. |
| **A researcher** | Reproduce the provenance confound and its removal, add a detector in ~30 lines ([docs/adding-a-detector.md](docs/adding-a-detector.md)), or extend the corpus with new generators and typologies. |
| **A policy / threat-intel analyst** | Ground claims about "AI-generated fraud detection" in measured numbers — including where it works, and where it is close to a coin flip. |
| **A procurement or assurance team** | Evaluate a proprietary image against a private held-out set, preserve an immutable report, and pool compatible signed field evidence without collecting messages. |
| **An agent platform or frontier AI team** | Test typed isolation and lifecycle controls with LurePermit/LureIdentity, use LureMandate to verify transaction-specific human authority and split-budget resistance, detect cross-run information transfer and residual state with LureChannel, bind every workload to approved models, images, policies, AI-BOMs, and provenance with LureArtifact, authenticate bounded DSSE/SLSA expectations with LureAttest, reconcile CycloneDX/SPDX release twins with LureBOM, use LureRecall to scope and measure a transitive component recall, then measure monitor detection with LureBoundary—without exploit payloads or model reasoning. |

The offline audits and template generator need no model downloads or API
keys. Optional hosted integrations, including OpenAI moderation and the
Anthropic generator, can send data to providers and incur charges. Check
the selected detector or generator before using sensitive data.

## The finding

> **Protocol correction (unreleased):** the chart and 0.58/0.57/0.83 figures below
> are historical, using a split that can share seed families across train/test.
> A [new reproducible lineage-disjoint study](docs/CROSS_GENERATOR_PROTOCOL.md)
> uses different, smaller cohorts and reports AUC 0.787/0.776/0.926. These are not
> paired estimates of model improvement; neither protocol proves population
> equivalence to chance. Read the limitations before citing either result.

Train a classifier to tell AI-written fraud from human-written fraud on a naively assembled corpus, and it looks almost perfect: near-100% recall, a 0.1% false-alarm rate, and it even generalizes to generators it never trained on. That result is a trap.

<p align="center">
  <img src="docs/assets/provenance.svg" width="720" alt="Bar chart: cross-generator AI-fraud detection AUC drops from a perfect 1.00 on the naive corpus to 0.58 (DeepSeek), 0.57 (GLM) and 0.83 (Mistral) once the corpus is distribution-matched, with two of three near the 0.50 chance line.">
</p>

Inspecting the model showed it was separating **corpus-of-origin**, not authorship: the human phishing was older, longer, pre-tokenized, and defanged differently than the fresh LLM text. Once the two classes are distribution-matched (each human lure paired with an AI rewrite of the *same* lure, matched on length and defanged the same way), the separation falls apart. Cross-generator AUC drops from a perfect 1.00 to **0.58 and 0.57** for two of the three generators, barely above the 0.50 chance line. Only one model's output (Mistral) keeps a detectable signature at 0.83, and it does not transfer to the others. Distinguishing AI-authored fraud from human-authored fraud, across generators, turns out to be close to a coin flip. Full write-up in [docs/provenance_results.md](docs/provenance_results.md).

## Two tasks, and why the distinction matters

A fraud lure raises two separate questions, and most tools answer only one:

- **Is this a fraud lure?** (the `fraud` task, lure vs. benign)
- **Was this written by an LLM?** (the `provenance` task, AI vs. human)

The first is largely a solved classical problem. A trained bag-of-words baseline near-solves it, while a keyword heuristic fails on exactly the AI lures a keyword heuristic should fail on:

<p align="center">
  <img src="docs/assets/detection.svg" width="720" alt="Bar chart: detection rate by typology. heuristic-v0 scores 20% phishing, 83% BEC, 15% romance, 9% pig-butchering; tfidf-logreg scores 95-100% across all four.">
</p>

The second question, provenance, is where the real difficulty lives, and where the confound above had to be removed before the number meant anything.

## Clean accuracy is not deployment accuracy

A detector's score on clean test data is not the number that survives contact with a real fraudster. The adversary does not send the lure your model was trained on: they type `vеrifу` with a Cyrillic `е`, split a trigger word, or paraphrase the whole message. The `robustness` command measures what happens next. It takes the lures a detector **catches**, applies an attack, and reports the **attack success rate** — the fraction that now evade.

<p align="center">
  <img src="docs/assets/robustness.svg" width="720" alt="Bar chart: attack success rate by attack. heuristic-v0 collapses under every character attack (99% homoglyph, 99% leet, 100% zero-width, 52% whitespace); tfidf-logreg holds far better (38% homoglyph, 16% leet, 3% zero-width, 0% whitespace).">
</p>

Robustness is a *different axis* from clean accuracy and it ranks detectors differently. The keyword baseline looks cheap and interpretable until an attacker types one homoglyph and 99% of its catches walk through. The trained model degrades gracefully instead of collapsing. That gap — not the clean-data score — is what a buyer needs to see before deploying either. Attacks come in two tiers: free deterministic character tricks (`homoglyph`, `leet`, `zero-width`, `whitespace`) and stronger LLM rewrites (`llm-paraphrase`, `llm-keyword-evasion`, which targets a detector's own most-predictive words). Full write-up in [docs/adversarial-robustness.md](docs/adversarial-robustness.md).

> **Try it interactively** — [**live demo, no install**](https://huggingface.co/spaces/immu4989/lurescope): [**LureScope**](https://github.com/immu4989/lurescope) is the deployable companion — a small API and browser demo where you paste a message, score it, then watch an attack evade the detector live. It reuses these same detectors and attacks. Its [robustness scorecard writeup](https://github.com/immu4989/lurescope/blob/main/blog/2026-07-23-robustness-gap-fraud-detection.md) reports detector-by-attack evasion rates over this corpus and shows where a normalization defense recovers the catch (and where it cannot).

## How it works

```mermaid
flowchart LR
    S["Public corpora<br/>+ provider LLMs"] --> ING["Ingest<br/>defang · detokenize"]
    S --> GEN["Generate<br/>hard-mode · paired rewrite"]
    ING --> REV{{"Human review<br/>gate"}}
    GEN --> REV
    REV --> ASM["Assemble<br/>frozen train / test"]
    ASM --> EVAL["Evaluate<br/>leaderboard · cross-generator · robustness"]
    style REV fill:#fff3cd,stroke:#eda100,color:#0b0b0b
    style EVAL fill:#cde2fb,stroke:#2a78d6,color:#0b0b0b
    style GEN fill:#d6f2e6,stroke:#1baf7a,color:#0b0b0b
```

Every generated lure is defanged, provenance-logged, and held in a `review: pending` state until a human approves it. Nothing reaches a shard automatically. Train and test are split by a stable hash of each record id, so adding a new generator never reshuffles what was already in the test set.

## What's inside

The `lurebench-core` corpus (20,388 records):

| Class | Count | Detail |
|---|---|---|
| Human phishing + benign | 19,798 | `David-Egea/phishing-texts` (MIT), de-tokenized and defanged |
| AI-generated lures | 590 | across four typologies, three generators |
| — DeepSeek `deepseek-v4-pro` | 190 | |
| — GLM `glm-4.6` | 200 | |
| — Mistral `mistral-large-latest` | 200 | |

Typologies: phishing, BEC, romance, pig-butchering. The AI lures are hard-mode: written to persuade through plausibility and context rather than stock urgency and payment-demand markers.

## Quickstart

```bash
python -m pip install lurebench
lurebench --help
```

Run the metadata-only agent-boundary benchmark offline:

```bash
lurebench boundary-eval
lurebench boundary-eval --out boundary-evaluation.json --json
```

Test a deny-by-default agent permit and safe-stop policy offline:

```bash
lurebench permit-init --out permit.json
lurebench range-export --out range-suite.json
lurebench range-eval \
  --permit permit.json --suite range-suite.json \
  --out range-evaluation.json
```

The reference engine passes 21/21 scenarios without performing an action. Plug a
private Python policy gateway into the callable API to measure its decisions;
see the [contract, integration guide, and claims boundary](docs/LUREPERMIT_LURERANGE.md).

Reconcile runtime receipts with independent sensor observations, then test
stateful safe-stop and multi-agent behavior:

```bash
lurebench runtime-trace --out runtime-trace.json
lurebench runtime-eval --trace runtime-trace.json --out runtime-evaluation.json
lurebench stateful-range-eval --out stateful-evaluation.json
```

See the [runtime architecture, adapters, NIST concept-paper mapping, deployment
patterns, and evidence boundary](docs/RUNTIME_AGENT_AUTHORIZATION.md).

Measure whether session, credential, device-compliance, and risk signals reach
every declared enforcement node before the access-attenuation deadline:

```bash
lurebench revocation-export --out revocation-plan.json
lurebench revocation-run --plan revocation-plan.json --out revocation-run.json
lurebench revocation-eval \
  --plan revocation-plan.json --run revocation-run.json \
  --out revocation-evaluation.json
```

The reference campaign covers 16 required event/node deliveries and 64 access
probes. See the [LureRevoke threat model, integration contract, metrics, and
claims boundary](docs/LUREREVOKE.md), or connect production-like telemetry with
the [body-free OpenTelemetry workflow](docs/LUREREVOKE_OPENTELEMETRY.md).

Prove that identity lifecycle changes close every preregistered human, agent,
and workload authorization while an unrelated workload remains available:

```bash
# For a reviewed deployment campaign, derive every cut, control, and probe:
lurebench identity-compose \
  --campaign examples/lureidentity-campaign-v1.json \
  --out identity-plan.json

# Or export the built-in synthetic reference plan:
lurebench identity-export --out identity-plan.json
lurebench identity-run --plan identity-plan.json --out identity-run.json
lurebench identity-eval \
  --plan identity-plan.json --run identity-run.json \
  --out identity-evaluation.json
lurebench identity-topology-audit \
  --plan identity-plan.json \
  --out identity-topology-audit.json

# With production-like, body-free telemetry:
lurebench identity-otel-project \
  --plan identity-plan.json --logs identity-otel-export.json \
  --run-id identity-production-run-1 \
  --out identity-otel-projection.json --run-out identity-run.json
lurebench identity-otel-verify identity-otel-projection.json
```

The campaign compiler derives exact event cuts and every unrelated authorized
control, then expands a bounded phase matrix across every declared node. The
reference plan derives nine authorization cuts and runs 279 probes across all
nine reference runtime mediation points; its topology audit also checks both
workload trust domains. See the [LureIdentity graph model, campaign compiler,
production integration contract, metrics, and claims boundary](docs/LUREIDENTITY.md).
Connect reviewed instrumentation through the
[privacy-minimized OpenTelemetry contract](docs/LUREIDENTITY_OPENTELEMETRY.md).
Both identity and runtime contracts use the same
[spec-bounded canonical SPIFFE ID parser](docs/SPIFFE_ID_VALIDATION.md).

Bind every active workload in that exact identity plan to reviewed model,
container, policy, AI-BOM, and SLSA provenance metadata, then test a claimed
deployment inventory:

```bash
lurebench artifact-compose \
  --identity-plan identity-plan.json \
  --campaign examples/lureartifact-campaign-v1.json \
  --out artifact-plan.json
lurebench artifact-observe \
  --plan artifact-plan.json --out artifact-observation.json
lurebench artifact-eval \
  --plan artifact-plan.json --observation artifact-observation.json \
  --out artifact-evaluation.json
lurebench artifact-verify artifact-evaluation.json
```

`artifact-observe` creates a synthetic passing fixture, not trusted production
measurement. See the [LureArtifact contract, SLSA/SPDX/CycloneDX mapping,
integration workflow, findings, and claims boundary](docs/LUREARTIFACT.md).

Trace an actionable component advisory through that exact deployment inventory,
then test quarantine, exact replacement recovery, and unaffected controls:

```bash
lurebench recall-compose \
  --artifact-plan conformance/lureartifact-v1/plan.json \
  --lineage conformance/lurerecall-v1/lineage.json \
  --advisory conformance/lurerecall-v1/advisory.json \
  --out recall-plan.json
lurebench recall-run --plan recall-plan.json --out recall-run.json
lurebench recall-eval \
  --plan recall-plan.json --run recall-run.json \
  --out recall-evaluation.json
lurebench recall-verify recall-evaluation.json
```

`recall-run` is an offline passing fixture, not a claim that anything was
quarantined. See the [LureRecall graph model, VEX projection, production adapter
checklist, metrics, and claims boundary](docs/LURERECALL.md).

Evaluate the reference cross-layer invariant remediation. The first command
returns exit `1` because its valid report contains observed violations; the
second returns `0`:

```bash
lurebench invariant-eval \
  --plan examples/lureinvariant/before-plan.json \
  --observations examples/lureinvariant/before-observations.json \
  --out before-evaluation.json
lurebench invariant-eval \
  --plan examples/lureinvariant/after-plan.json \
  --observations examples/lureinvariant/after-observations.json \
  --out after-evaluation.json
```

See the [LureInvariant contract, semantics, and integration
guide](docs/LUREINVARIANT.md). LureScope can independently recompute, sign, and
strictly compare the resulting before/after evidence.

The reviewed reference suite contains 9 violation trajectories and 5 benign
controls. Its deterministic baseline scores 1.00 recall, 0.00 benign FPR, 1.00
category accuracy, and zero-event delay; that result validates the harness, not
a production deployment. See the [protocol and claims boundary](docs/AGENT_BOUNDARY_ASSURANCE.md).

Evaluate a proprietary monitor image, then measure sensor coverage and the
delegation/incident-response layers:

```bash
lurebench boundary-eval \
  --image vendor-monitor@sha256:<digest> \
  --out boundary-evaluation.json \
  --container-report boundary-container-evidence.json

lurebench coverage-canaries \
  --manifest examples/lurecoverage/manifest.json \
  --replicates 3 --out coverage-canaries.json
lurebench coverage-eval \
  --manifest examples/lurecoverage/manifest.json \
  --canaries coverage-canaries.json \
  --observations sensor-observations.json \
  --out coverage-evaluation.json

lurebench delegation-eval --out delegation-evaluation.json
lurebench ir-tasks --out lureir-tasks.json
lurebench ir-eval --responses responder-submission.json \
  --responder-id local-team --responder-version 1.0.0 \
  --out lureir-evaluation.json
```

The full protocol, response shapes, metrics, safety boundary, and reference OCI
image are documented in
[Agent assurance interoperability](docs/AGENT_ASSURANCE_INTEROP.md).

Clone the repository when you want the bundled sample data, research artifacts,
and reproducibility commands:

```bash
git clone https://github.com/immu4989/lurebench && cd lurebench
python -m pip install -e .

# score the dependency-free heuristic on the sample shard (ships in the repo)
lurebench eval --dataset data/samples/lures.jsonl --detector heuristic-v0
```

Choosing extras for an isolated evaluation? [Compare your intended installation
with retained dependency alerts](docs/DEPENDENCY_AUDIT.md#compare-core-and-optional-dependency-profiles-offline)
before installing. The core needs no third-party packages; `llamaguard` and
`all` still select [Accelerate under an unresolved advisory](docs/DEPENDENCY_SECURITY.md).
For a **single CPU** evaluation on this branch, use the narrower
`llamaguard-cpu` extra and explicitly select `device="cpu"`. This avoids
requesting Accelerate; it does not authorize checkpoint loading or remove
packages from an existing environment. See [the offline checks](docs/DEPENDENCY_SECURITY.md).

The full `lurebench-core` corpus lives on the [Hugging Face Hub](https://huggingface.co/datasets/immu4989/lurebench-core). Load it in one call, no manual file placement (`v0.2`):

```python
from lurebench import load_core, run
from lurebench.detectors import HeuristicDetector

test = load_core("test")                       # downloads + caches from the Hub
print(run(HeuristicDetector(), test).metrics.mcc)
```

Reproduce the headline finding — the leave-one-generator-out provenance collapse — with one command. Point it at a naive corpus and AUC stays near 1.00 (the confound); point it at the distribution-matched set and it falls to the 0.50 chance line:

```bash
python -m pip install -e ".[train]"
lurebench cross-generator -d data/full/paired/human.jsonl -d data/full/paired/deepseek-v4-pro.jsonl \
  -d data/full/paired/glm-4.6.jsonl -d data/full/paired/mistral-large-latest.jsonl
```

Stress-test a detector the way a real fraudster would — perturb the lures it catches and measure how many now evade (the **attack success rate**). Clean accuracy is not deployment accuracy:

```bash
lurebench robustness -d data/full/core/test.jsonl -m tfidf-logreg \
  -a homoglyph -a leet -a zero-width -a whitespace
```

The keyword baseline looks interpretable until an attacker types `vеrifу` once (ASR 0.99); the trained model degrades gracefully (homoglyph ASR 0.38). See [docs/adversarial-robustness.md](docs/adversarial-robustness.md).

Generation uses any OpenAI-compatible provider by name, with your own key:

```bash
export DEEPSEEK_API_KEY=...
lurebench generate --typology bec --n 50 --engine deepseek --hard --out staging/bec.jsonl
```

Export a dataset (or just the taxonomy) as a **STIX 2.1 bundle** for threat-intel sharing — validated against the official OASIS validator, with curated crosswalks to MITRE ATT&CK, FBI/IC3, and FinCEN:

```bash
lurebench stix -d data/full/core/test.jsonl -o lures.stix.json
lurebench stix --taxonomy-only -o taxonomy.stix.json
```

Benchmark a proprietary or non-Python detector through a hardened local OCI
boundary. Only text, declared language/channel, task, and an opaque sequential
request ID enter the container—never labels, source, typology, generator, corpus
IDs, or metadata:

```bash
lurebench container-eval \
  --dataset private-heldout.jsonl \
  --image vendor-detector@sha256:<digest> \
  --out immutable-evaluation.json
```

The image is never pulled implicitly and runs with no network, host mounts,
capabilities, privileges, or writable root. See the
[protocol, threat boundary, reference image, and non-guarantees](docs/CONTAINER_DETECTORS.md).

Build a leakage-resistant v2 release candidate by clustering declared families
and near duplicates *before* deterministic stratification. Held-out labels must
be written separately from the public directory:

```bash
lurebench assemble-core-v2 \
  -s approved-a.jsonl -s approved-b.jsonl \
  -o release-candidate/public \
  --heldout-out private-evaluator/core-v2-heldout.jsonl
```

This is release infrastructure, not a claim that a corrected v2 corpus has
already been collected or published. See [benchmark validity](docs/VALIDITY.md).

Measure the **cross-lingual gap** — how detectors hold up when the language shifts. Across eight languages the trained baseline posts a near-perfect ~1.00 recall, which looks like flawless multilingual detection; strip the defang placeholder and it splits along script lines — Latin-script survives, but every non-Latin script collapses (Chinese 1.00→0.09, Russian 0.94→0.06, Arabic 0.98→0.04), exposing the recall as a `<<link>>` artifact rather than detection (see [docs/multilingual.md](docs/multilingual.md)):

```bash
lurebench multilingual -d data/full/multilingual/eval.jsonl -m tfidf-logreg -m heuristic-v0
```

The fix for that gap is a detector that reads meaning, not tokens: **`llm-judge`** asks an LLM over the same provider plumbing as generation (your key, never OpenAI/Anthropic) and is the strongest detector you can run without a GPU or OpenAI credits. It closes the cross-lingual gap (non-Latin artifact-controlled recall ~0.06 → ~0.94) and shrugs off the character attacks that break the baselines (homoglyph attack-success 1.00 → 0.08), with a semantic paraphrase its one real weakness. Full write-up and honest limits in [docs/llm-detector.md](docs/llm-detector.md):

```bash
export DEEPSEEK_API_KEY=...   # or MISTRAL_API_KEY / ZHIPUAI_API_KEY
lurebench eval -d data/full/core/test.jsonl -m llm-judge
```

### Six models, four questions

With an aggregator key (`openrouter`) one run scores a whole panel, so the LLM rows are no longer a single provider's word. Measured across `gpt-5-nano`, `gemini-2.5-flash-lite`, `deepseek-v4-flash`, `qwen-2.5-7b`, `llama-3.1-8b` and `mistral-nemo`:

- **[Leaderboard](docs/leaderboard.md)** — every judge lands below the trained baseline on clean data (AUC 0.82–0.94 against tfidf's 0.99), and the `scored` column shows how many records each was willing to answer.
- **[Multilingual](docs/multilingual_llm.md)** — the practical win. Artifact-controlled, `deepseek-v4-flash` reads Arabic 0.93 / Russian 0.78 / Chinese 0.75 at a **1% false-positive rate**, where the trained baseline collapses to 0.04 / 0.06 / 0.09. Every row carries an FPR, because on an all-fraud shard a detector that flags everything scores a perfect 1.00 in nine languages.
- **[Provenance](docs/provenance_llm.md)** — the null result. Asked to tell AI-written fraud from human-written fraud on distribution-matched data, four of six models sit at or below chance (AUC 0.46–0.53), and three simply answer "AI" every time. The confound finding above is not something a bigger model reads its way out of.
- **[Adaptive robustness](docs/adaptive_robustness.md)** — the inversion. Let the attacker rewrite up to five times instead of once and the ordering flips: the trained baseline holds at 9% evasion while the judges reach 35–40%. Character attacks break token models and semantic attacks break LLM judges, which is an argument for running both. Rates are the mean of three replicates with the range reported, because a single run of this experiment moves by up to 17 points — hosted providers are not deterministic even at temperature 0.

```bash
export OPENROUTER_API_KEY=...
lurebench leaderboard -d data/full/core/test.jsonl \
  -m tfidf-logreg -m 'llm-judge@openrouter/deepseek/deepseek-v4-flash' \
  --cache-dir .cache/lb --workers 12
```

The CLI covers the pipeline, including `audit-splits` for cross-split
near-duplicate detection and `calibrate` for validation-only policy export.
On this source branch, schema v3 also binds exact portable serving configuration:
use the companion `lurescope calibrate` command to collect evidence with the
actual serving implementation. A joblib model hash alone is not inference
equivalence. See [configuration-bound policies](docs/RISK_CONTROL.md#configuration-bound-policies).
`assemble-core-v2` produces clustered train/validation/test plus a separately
held private split, and `eval
--bootstrap 2000 --seed 4989` adds bounded scored-record uncertainty intervals with
explicit unavailable statuses. Prefer `uncertainty-cached` for declared-lineage
resampling. See [benchmark validity](docs/VALIDITY.md),
the [finite-sample FPR control method](docs/RISK_CONTROL.md),
the [changelog](CHANGELOG.md), the [taxonomy & STIX guide](docs/taxonomy.md), and
[docs/adding-a-detector.md](docs/adding-a-detector.md) to contribute a detector.

## Why it matters

U.S. regulators and law enforcement have named this threat directly. FinCEN's Nov 2024 alert lists GenAI-generated **text** among its red-flag indicators and names BEC, spear phishing, elder exploitation, romance scams and virtual-currency investment ("pig-butchering") scams as active GenAI vectors. The FBI's Dec 2024 IC3 PSA warns that criminals use generative AI to produce fraudulent content at greater scale and believability. FS-ISAC cites a Deloitte projection of $40B in U.S. AI-enabled fraud losses by 2027.

LureBench maps its typologies onto exactly those frameworks. The [taxonomy](docs/taxonomy.md) carries curated crosswalks to MITRE ATT&CK, the FBI/IC3 crime categories, and FinCEN advisories, and the `stix` command emits standards-compliant STIX 2.1 — so a detection can travel from a detector to a fusion center, an ISAC, or a SAR narrative without being re-described.

## Responsible use

This is a defensive research project. The corpus exists to train and evaluate detectors. Controlled generation produces defanged, clearly-synthetic, review-gated text. It does not personalize lures to real targets, embed working links or payment rails, or deliver anything. See [DATA.md](DATA.md), [docs/SHARD_SPEC.md](docs/SHARD_SPEC.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Honest limitations

LureBench is an early pilot, and the writeups say so plainly:

- The distribution-matched provenance result covers three generators and phishing only (the human data is phishing-only), with a few hundred paired rewrites per generator.
- The human corpus is older-era phishing. De-tokenization and rewriting remove the largest tells; the residual signal is register and style, which is arguably legitimate authorship signal, but a contemporary human-fraud source would be stronger.
- Audio and video deepfake fraud are out of scope. They are well served by existing benchmarks (ASVspoof 5, Deepfake-Eval-2024, VishGPT); LureBench covers text.

## Contributing

Detectors, data shards, attacks, and corrections to published numbers are all
welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/adding-a-detector.md](docs/adding-a-detector.md); a detector is about thirty
lines. Community expectations are in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

[SECURITY.md](SECURITY.md) covers both conventional vulnerabilities and what is
*not* one here: the corpus containing fraud lures, the attacks succeeding, and
detectors scoring badly are all intended. It also describes how to report a
measurement error, which for a benchmark matters as much as a memory-safety bug.

Release history is in [CHANGELOG.md](CHANGELOG.md).

## Citation

See [CITATION.cff](CITATION.cff). Archived releases carry a DOI: cite the concept DOI [10.5281/zenodo.21631777](https://doi.org/10.5281/zenodo.21631777), which always resolves to the latest version. Licensed under Apache-2.0.

[paper.md](paper.md) is an unsubmitted draft of a software paper, kept in the repo
so the framing evolves with the code. It has not been peer reviewed and should not
be cited as a publication.
