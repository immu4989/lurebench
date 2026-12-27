# Dependency security review

## Evaluate the CPU adapter without Accelerate (unreleased)

Use a separate, approved environment. For `device="cpu"`, install only
the `llamaguard-cpu` extra from this checkout. Do not combine it with
`llamaguard` or `all` if the objective is to omit Accelerate. The latter
profiles still include the [unpatched advisory](https://github.com/advisories/GHSA-4j2p-28q2-5m79).
The CPU option is about placement and Accelerate dispatch, not binary
size: platform-specific Torch dependencies may still include GPU libraries.
Check capacity and [review the actual installation](DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline).

The upstream adapter omits `device_map` on CPU and explicitly requests
tensor input from the tokenizer. Mapped loading keeps the old placement
behavior. Upstream cache identities changed; do not reuse prior score caches.
The explicit loading opt-in is still mandatory. A local file, pinned
revision or safetensors extension is not a trust decision.

To check the adapter with generated test data in a fresh environment:

```sh
uv sync --locked --extra llamaguard-cpu --extra dev
LUREBENCH_TEST_GUARD_CPU=1 HF_HUB_OFFLINE=1 .venv/bin/python -m pytest -q tests/test_llama_guard_cpu_stack.py
```

Installation may download packages. The test itself loads no external
weights: it creates a five-token vocabulary and a one-layer synthetic
model, saves and reloads local safetensors and verifies a known two-token
continuation. The test passed locally on Python 3.13 with Torch 2.13.0,
Transformers 5.25.0 and no Accelerate. This does not measure fraud detection,
size a production deployment or validate an external model.

## Selected installation profiles and Transformers update — 25 December 2026

For standard-library evaluation, install the core package only. For a training
job with receipts, select `train,receipts` instead of `all`. In a fresh
environment these selections avoid the optional Accelerate stack. This is **not**
a reason to dismiss a lock alert or to trust an existing environment.
Use the [offline profile check](DEPENDENCY_AUDIT.md#compare-core-and-optional-dependency-profiles-offline)
with the intended extras and interpreter before approving a deployment.

The [Transformers advisory](https://github.com/advisories/GHSA-p9cj-vqc4-6qf6)
concerns enforcement of the pinned model by upstream serving endpoints; it
does not establish that a LureBench evaluation exposes those endpoints.
The reviewed lock now selects [5.25.0](https://github.com/huggingface/transformers/releases/tag/v5.25.0)
instead of 5.15.0. The `binoculars`, `llamaguard` and `all` extras, uv
constraints and explicit pip constraints all require at least 5.25.0. The
resolver also updated huggingface-hub, hf-xet and tokenizers, and added kernels
and tomlkit. Rebuild and verify isolated environments; changing a checkout does
not update installed packages or a public release.

An authorized read-only snapshot contained 49 open default-branch alerts.
Two matched the previous local lock. After the update, 48 were outside their
reported ranges, including the critical alert. **Accelerate 1.14.0 still
matched** [GHSA-4j2p-28q2-5m79](https://github.com/advisories/GHSA-4j2p-28q2-5m79);
no patch was listed. The retained snapshot and reports were not committed.

| Local selection, macOS ARM, Python 3.13 | Selected packages | Matches in supplied snapshot |
|---|---:|---|
| Core | 0 | None |
| `train,receipts` | 8 | None |
| `binoculars` | 36 | None |
| `llamaguard` | 38 | Accelerate |
| `all` | 58 | Accelerate |

The independent all-extras runtime advisory audit checked 91 selected packages
and returned one finding (Accelerate); the separate six-package build inventory
returned none. Both retained reports replayed against the checkout. A CPU-only
in-memory synthetic forward pass with Transformers 5.25.0 and Torch 2.13.0
succeeded without external weights, and the Hub call signatures accepted the
arguments used here. This did not test real model loading, upstream model
quality, the separate Binoculars implementation or credentialed Hub operations.
The upstream-loading restrictions below remain necessary.

In a separate, temporary environment the built wheel and its `binoculars`
dependency selection matched all 37 observed names and versions. Comparing
the same retained metadata with the core profile instead identified all 36
dependencies as unexpected. This checks [installation drift](DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline),
not what any operator has installed. The separate upstream Binoculars
implementation was not installed or evaluated.

## Accelerate upstream position — 12 December 2026

The [maintainer's 13 November response](https://github.com/huggingface/accelerate/issues/4525)
states that this documented checkpoint load-time risk will not be fixed and that
the project intends to request CVE withdrawal. A withdrawal request is not a
completed withdrawal or a code fix. At this review, the
[GitHub advisory](https://github.com/advisories/GHSA-4j2p-28q2-5m79) still lists
`<=1.14.0` as affected, with no patched version.

Static review of the
[1.16.0 tagged loader](https://github.com/huggingface/accelerate/blob/v1.16.0/src/accelerate/utils/modeling.py#L1748-L1756)
still finds index values joined directly to the checkpoint folder without a
containment check at that point. This is evidence against treating a version
bump as the shard-path remediation, not an exploit demonstration or a complete
reachability assessment of LureBench's Transformers adapter. The dependency lock
remains unchanged; no model was downloaded or executed.

The offline alert comparator deliberately distinguishes **range membership**
from **remediation**. Its `outside_reported_range` row and
`no_reported_range_matches` summary (CLI exit 0) establish only that the supplied
range did not match the supplied lock. They do not establish a patched release,
safe checkpoint loading, a complete/current audit, or closed GitHub alerts.
Regression fixtures cover 1.14.0, 1.15.0 and 1.16.0 against the same supplied
range, including a lock with both affected and outside-range versions; these are
synthetic comparisons, not installed-framework tests.

Keep the existing refusal of implicit upstream model loading. An intentional
opt-in still requires separately reviewed artifacts and isolation; immutable
revisions, Safetensors and [checkpoint preflight](CHECKPOINT_PREFLIGHT.md) do not
patch upstream or make arbitrary checkpoints trusted. No advisory exception,
dismissal, suppression, dependency upgrade or remote change was made. The dated
GitHub alert counts below are historical, not refreshed by this source review.

## Mandatory installer-policy checks

CI and the low-privilege release build now require the explicit pip-policy tests
before packaging. The isolated tool environment pins pip 26.3, pytest 9.1.1 and
packaging 26.3. Tool setup may download packages; the resolver tests themselves
use only synthetic local wheels with offline dry runs. Local runs remain opt-in
through `LURE_PIP_PYTHON`. This does not make the constraints automatic for users,
prove actual third-party runtime compatibility, or authorize a release.

## Filelock security refresh

The reviewed lock and both installer policies now require Filelock 4.3.0,
superseding the historical 4.2.7 selection and 4.2.1 floor below. Other locked
package versions are unchanged. See the maintainer's
[4.3.0 release notes](https://github.com/tox-dev/filelock/releases/tag/4.3.0).

The retained runtime audit for macOS ARM / Python 3.13 selected 89 packages.
Before this update it reported 30 Filelock findings plus one Accelerate finding;
afterward it reports only the Accelerate 1.14.0 finding. This is platform-selected
lock coverage, not a scan of every installed environment or operating system.
No GitHub alert was dismissed. Existing environments are not upgraded by editing
the lock or constraints. The unresolved Accelerate limitations still apply.

## Retained alert review — 1 December 2026

A fresh, paginated, read-only GitHub lookup returned 19 open LureBench alerts and
44 open LureScope alerts. Exact replay against the current local locks found
18 Bench rows and all 44 Scope rows outside their supplied affected ranges.
Accelerate 1.14.0 still matched GHSA-4j2p-28q2-5m79; the
[upstream advisory](https://github.com/advisories/GHSA-4j2p-28q2-5m79)
still listed no patched release. It remains unresolved.

These are comparisons with the proposed branch, not closure of default-branch
alerts, a fresh complete vulnerability audit, or proof of runtime reachability.
No alert was dismissed and no dependency version was changed. Private retained
snapshots and replay reports are under
`/private/tmp/lure-dependency-review.Ow1DTS`, not committed to either repository.

## Explicit pip security constraints — 1 December 2026

The unreleased source branch includes `lurebench/security-constraints.txt` in
its source archive and wheel. It mirrors this project's reviewed uv security
floors without adding those packages as mandatory runtime dependencies. Ordinary
pip does **not** discover or enforce this file automatically; pass it explicitly
when resolving a reviewed checkout, wheel or selected extras:

```sh
python -m pip install --constraint ./lurebench/security-constraints.txt ".[openai]"
```

Run from this reviewed checkout in a fresh approved environment. The example
may download dependencies; no dependencies are downloaded by the constraints
file itself. Constraints restrict selected versions, not what packages are
installed. They do not force an existing environment to upgrade, provide a full
lock or establish that every dependency is vulnerability-free. Never use
`--no-deps` as a substitute for resolution and verification.

These are installation constraints, **not isolated build constraints**. In
particular, the optional setuptools floor does not by itself secure a build
environment. Use the hash-pinned build procedure in
[BUILD_ENVIRONMENT.md](BUILD_ENVIRONMENT.md); see
[pip's constraints and build-constraints documentation](https://pip.pypa.io/en/stable/user_guide/#constraints-files).
They do not resolve the companion optional Accelerate advisory or close GitHub
alerts. Audit the resulting environment and its selected extras separately.

Tests require exact agreement with uv floors and the reviewed universal lock.
An opt-in offline check (`LURE_PIP_PYTHON=/absolute/approved/python`) exercises
real pip resolution with synthetic wheels: old direct/transitive pins reject,
floor versions resolve, and unrequested packages are not installed. Every run
uses `--dry-run --no-index --ignore-installed`; no fixture wheel is installed.
These tests do not certify compatibility of actual third-party packages.

These findings describe this source branch, not an already-published release.
Dependency resolution is not runtime reachability analysis or a security
certification. The core harness has no required third-party dependencies.

## Companion visualization review — 4 November 2026

LureScope's optional visualization stack previously locked Pillow 12.3.0 through
Matplotlib. Its reviewed source branch now requires and locks Pillow 13.0.0+ for
the `viz` extra and adds real synthetic PNG compatibility checks. The reviewed
LureBench lock contains no Pillow package; no imaging requirement was added here.
This does not assess arbitrary user-selected plugins or environments. See the
companion [dependency review](https://github.com/immu4989/lurescope/blob/feat/lurepermit-lurerange/docs/DEPENDENCY_SECURITY.md)
for advisory scope, installation instructions and unreleased-status limits.
The unresolved Accelerate assessment below is separate and unchanged.

## Security baseline refresh on 3 November 2026

This unreleased source branch requires **Python 3.11 or newer**. Python 3.10
[reached end of life on 1 October 2026](https://devguide.python.org/versions/).
The patched filelock line requires Python 3.11; retaining the old project
minimum made universal dependency resolution fail. No vulnerable Python 3.10
fallback or misleading conditional extra was added. Create a new Python 3.11+
environment before installing this branch; published releases are unchanged.

The optional lock now selects certifi 2026.10.23, filelock 4.2.7, and setuptools
84.2.1. uv project constraints require at least 2026.10.19, 4.2.1, and 84.1.0,
respectively. Existing HTTPX2 and urllib3 floors remain. Unrelated package
versions remain pinned; Python-3.10-only branches are removed from the lock.

- [Certifi's maintainer advisory](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2)
  covers a compromised emSign trust anchor. The floor includes the subsequent
  restoration of unaffected roots, rather than using the initial removal alone.
- [Filelock 4.2.1 release notes](https://github.com/tox-dev/filelock/releases/tag/4.2.1)
  describe fixes for unsafe lock-path handling, side files, permissions, and
  bounded acquisition. Updating the dependency does not prove that every lock
  API or supported operating system is safe in an application configuration.
- [Setuptools' advisory](https://github.com/advisories/GHSA-xmj3-9gf7-h52w)
  covers path escape in legacy Windows wheel installation. The floor is 84.1.0.
  LureBench itself still builds with Hatchling; setuptools is an optional
  transitive dependency, not a new core requirement.

The GitHub default-branch lookup returned 17 open alerts at this review: five
HTTP-library alerts already addressed in this branch, eleven certifi/filelock/
setuptools alerts covered by these updated version ranges, and the unresolved
Accelerate alert. This is version-range triage, not demonstrated runtime
reachability or an exhaustive vulnerability assessment. No alert was dismissed.
The advisory still lists no patched Accelerate release; the loading boundaries
and explicit limitations below remain necessary.

Pulling a lockfile does not update an environment. For source development, use
`uv sync --locked --python 3.11 --extra dev --extra train` after reviewing the
changes; rebuild images that bundle older dependencies. uv constraints do not
propagate into wheel metadata or independent pip resolutions. Consumers must
audit their own selected extras, installer, interpreter, and deployment image.
The minimum-version tests check project and lock agreement, not new advisories.
CI installation uses `uv sync --locked` so a stale lock fails instead of silently
ignoring changed project requirements; this does not discover new advisories.
Nothing here changes a deployment or publishes a package.

## urllib3 update on 10 October 2026

The optional lock selects urllib3 2.8.0, replacing 2.7.0, with a uv resolution
floor of 2.8.0. This addresses the upstream
[unbounded chunk-size line](https://github.com/advisories/GHSA-vxq7-64xx-v4gw) and
[chunked Deflate loop](https://github.com/advisories/GHSA-gh4c-6fx4-qh6g)
advisories in that lock. The Requests streaming API can expose these urllib3
paths. Regression tests require every locked urllib3 entry to meet the floor;
the core package still has no required HTTP dependency.

These constraints apply to uv project resolution, not independently resolved
consumer environments. Existing installations need an explicit dependency
update. GitHub's default-branch alerts remain until reviewed changes reach the
default branch and its dependency graph is refreshed; a local lock change does
not dismiss them. The separate HTTPX2 and Accelerate assessments below still apply.

## HTTPX2

The optional dependency lock now selects HTTPX2 and HTTPCore2 2.13.0. A uv
constraint prevents HTTPX2 below 2.12.0 from returning during resolution.
This addresses the reviewed HTTPX2 advisories
[decompression amplification](https://github.com/advisories/GHSA-8xx6-hgc6-gc2m),
[multipart header injection](https://github.com/advisories/GHSA-h4x7-gw46-3wm6),
and [conflicting framing headers](https://github.com/advisories/GHSA-pf96-p4fj-6566)
in this lock. No provider endpoint was called during remediation.

The constraint applies to uv project resolution; it is not a runtime patch or
a dependency requirement embedded in the wheel. Consumers managing their own
optional provider environment must independently update its HTTPX2 dependency.
Existing environments are not upgraded by merely pulling the changed lock.

## Accelerate remains unresolved

Rechecked on **3 November 2026**: the advisory still reports no patched release.
The dependency was not upgraded or the alert dismissed on the assumption of a fix.

[GHSA-4j2p-28q2-5m79](https://github.com/advisories/GHSA-4j2p-28q2-5m79)
lists Accelerate through 1.14.0 as affected and currently lists no patched
release. The optional Llama Guard extra still resolves Accelerate 1.14.0.
Do not treat the HTTPX2 update as resolution of this separate alert.

The advisory concerns shard filenames supplied through checkpoint indexes to
`load_checkpoint_in_model` and `load_checkpoint_and_dispatch`. LureBench calls
Transformers `from_pretrained`, rather than those functions directly. Inspection
of the locked Transformers 5.15.0
[Accelerate integration](https://github.com/huggingface/transformers/blob/v5.15.0/src/transformers/integrations/accelerate.py)
found `dispatch_model`, not direct calls to the two named loading functions.
This limited static observation does not prove non-reachability for every model,
configuration, older allowed dependency version, or future dependency change.

Until a patched upstream release is verified, do not load untrusted checkpoints
with this optional stack. Use reviewed immutable artifacts, a dedicated
low-privilege environment without unrelated secrets, and externally enforced
resource limits. Keep the alert open; no exception or advisory dismissal was
created. Model downloads and large-model loading were not performed in this
review, so compatibility has not been established through a real gated-model run.

## Adapter safeguards reviewed on 2026 10 02

The upstream advisory still lists no patched version as of this review. The
Llama Guard adapter now passes `trust_remote_code=False` to both loaders and
`use_safetensors=True` to the model loader. An optional `revision` accepts only a
40-character lowercase commit hash, and `local_files_only=True` requests offline
loading. These are explicit loader controls, **not a patch** for shard traversal,
not an atomic directory-integrity guarantee, and not authentication of a publisher.
The separate checkpoint preflight remains inspection rather than safe execution.

Configuration and inference contracts are tested using in-process stubs only.
No gated model was downloaded or loaded. Do not infer that all allowed versions,
devices, or model variants were tested. A real optional-stack compatibility run
still needs reviewed artifacts, isolation, resources, and separate authorization.

## Binoculars upstream loading boundary

The source branch now disables implicit Binoculars construction before importing
the optional package. Use a separately reviewed backend or explicitly opt into
upstream remote-code/model-loading behavior. The adapter's bounded input and
finite-score checks protect the measurement contract, not model execution.
See [the loader, proxy-score, and cache migration contract](DETECTOR_OUTCOMES.md#binoculars-provenance-baseline).
No model weights, third-party code, or dependencies were downloaded during this
change. The Accelerate advisory above remains a separate unresolved issue.

## Llama Guard loading boundary on 13 October 2026

Llama Guard now refuses default construction before importing model frameworks.
Callers must supply a reviewed backend or explicitly accept upstream loading
with `allow_unsafe_upstream=True` in a separately isolated Python workflow.
Safetensors-only loading, remote-code refusal, pinned revisions, and offline
flags remain additional controls, not substitutes for artifact review.
See the [backend and cache contract](DETECTOR_OUTCOMES.md#llama-guard-safety-verdicts).

The companion service requires an operator opt-in and an immutable Hub revision
before loading this optional model. Neither request model/engine strings nor a
warm cache bypasses that gate. These changes reduce accidental exposure; they
do not patch Accelerate or prove the named vulnerable functions are reachable
through this adapter. The [upstream discussion](https://github.com/huggingface/accelerate/issues/4067)
places the dispute around the trust boundary for checkpoint inputs. Do not infer
a fixed release from an advisory's version-range cutoff or a closed issue.

The **13 October 2026** GitHub alert review found six open default-branch Bench alerts: five concern
HTTP-library versions already updated in this branch's lock, and one concerns
Accelerate. Scope returned no open dependency alerts in that review. Neither
result certifies runtime safety, and no alert was dismissed or remotely changed.
Consumer pip environments still need their own dependency review; uv constraints
are not wheel requirements. No real Llama Guard model was downloaded or executed.
