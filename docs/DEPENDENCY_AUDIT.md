# Dependency advisory evidence

The separate [checked lockfile SBOM projection](LOCK_SBOM.md) retains a universal
component/edge inventory. It does not replace this environment-selected advisory
audit, provide a complete product SBOM or waive known findings.

This maintenance check audits **public PyPI dependency versions**, not messages,
models, agency records, application behavior, or procurement compliance. It uses
[PyPA pip-audit](https://github.com/pypa/pip-audit) against a temporary
[uv lockfile export](https://docs.astral.sh/uv/concepts/projects/export/).
It does not implement a vulnerability database or silently ignore findings.

## Compare retained GitHub alerts with a proposed lock

GitHub [Dependabot alerts](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-alerts)
track the default branch. A proposed branch can contain different locked versions
without closing those alerts. The source-only reviewer script
`scripts/reconcile_dependabot.py` compares a **retained open-alert snapshot**
against this checkout's exact `pyproject.toml` and `uv.lock`, without network
access, project imports, package installation, alert dismissal or source changes.

Use a trusted checkout and approved Python 3.11+ environment containing
**packaging==26.3**. First run `uv lock --check --offline`; identity/graph checks
in the comparison do not establish dependency-resolution freshness.
To collect your own snapshot, an authorized GitHub CLI session and jq can run:

```sh
alert_review_dir="$(mktemp -d)"
gh api --paginate --slurp \
  'repos/OWNER/REPOSITORY/dependabot/alerts?state=open&per_page=100' \
  | jq 'add' > "$alert_review_dir/alerts.json"
```

Replace OWNER/REPOSITORY with the reviewed repository; use a private destination.
Check both commands succeeded before proceeding. The GitHub CLI's `--slurp`
cannot be combined with its `--jq`; the pipeline uses the separate jq executable.
The comparison accepts the complete flat array or the same records projected to
`number`, `state`, `html_url`, `dependency`, `security_vulnerability`, and
`security_advisory` containing `ghsa_id`, `severity`, `withdrawn_at`.
Other advisory details are not needed in a minimized review snapshot.
Retained alert data may be sensitive; do not commit private repository snapshots.

```sh
python -B -I scripts/reconcile_dependabot.py --root . \
  --alerts "$alert_review_dir/alerts.json" --repository OWNER/REPOSITORY \
  --out "$alert_review_dir/comparison.json"
python -B -I scripts/reconcile_dependabot.py --root . \
  --alerts "$alert_review_dir/alerts.json" --repository OWNER/REPOSITORY \
  --verify "$alert_review_dir/comparison.json"
```

The report counts every supplied alert, binds all three input byte strings,
retains advisory IDs, known patch declarations and all locked versions of each
matched public PyPI package. Repository URLs and the two package declarations
must agree. It checks **all universal-lock versions**, not a selected deployment's
markers or runtime reachability. No version is called safe simply because the
advisory mentions a first patched release: membership in its reported range
determines the result.

| Exit | Comparison outcome | Meaning |
|---|---|---|
| 0 | `no_reported_range_matches` | Every supplied alert was evaluated; matching locked packages are outside those reported ranges or absent from this lock |
| 1 | `affected` | At least one locked version matches a reported range, including findings with no listed fix |
| 2 | `incomplete` or failed comparison | Empty snapshot, unsupported scope/range/version, malformed input, changed sources, replay mismatch or tool failure; not a clean result |

Individual rows distinguish `affected`, `outside_reported_range`,
`package_absent` and `not_evaluated`. Unsupported ecosystems/manifests, withdrawn
advisories and alerts against the local editable project remain explicitly
unevaluated. Pinned [PyPA range semantics](https://packaging.pypa.io/en/stable/specifiers.html)
are used for supported final releases; prerelease, development and local-version
cases, self-contradictory empty ranges and arbitrary equality (`===`) require
separate review. These conservative
limitations prevent ambiguous cases from disappearing into an apparent fix.
A finding remains counted even when another row makes the overall report incomplete.

Bounds are 16 MiB per input/report, 10,000 alerts, 1,000,000 version comparisons
and the existing lock graph bounds. JSON rejects duplicate keys, non-finite
numbers, lone surrogates, excessive depth and excessive structure. New reports
use exclusive creation with mode 0600; verification never rewrites them.
Inputs and verification output are reread to catch ordinary concurrent changes,
not an adversarial writer or an atomic filesystem snapshot. Trusted ancestors
are required; an I/O failure during creation can leave an incomplete new report.

**No exit code establishes complete pagination, current advisory coverage,
GitHub resolution, issuer authentication, installed exposure or release approval.**
The report describes only supplied alerts and retained source bytes. Keep the
snapshot, matching checkout revision and trusted reviewer scripts; run the
separate fresh runtime/build audit before a release. This workflow neither
merges a fix nor dismisses an alert.

## Run from a trusted checkout

Use Python 3.11+ and reviewed uv (CI pins 0.12.3). Choose a **new** directory whose
parent exists; a previous report is never overwritten:

```sh
python scripts/audit_dependencies.py --out /tmp/lure-dependency-audit-unique
python scripts/audit_dependencies.py --scope build --out /tmp/lure-build-audit-unique
```

The default `--scope runtime` exports all extras and dependency groups with `--locked --offline`
and omits the local project. In an isolated environment, pinned `packaging==26.3`
parses the exact pins and evaluates environment markers before any advisory call.
The runner then uses `pip-audit==2.10.1` on that same interpreter with
`--no-deps --disable-pip --strict`, and reconciles its complete package/version
inventory against the expected selection. It does not install project
extras, resolve replacement project versions, run project code, or use `--fix`.
The audit tool and its dependencies may be downloaded into uv's tool cache.
Public package names/versions are sent to the advisory service. Private indexes,
Git dependencies, other local projects, and non-PyPI registry sources are refused
before export; this script is not suitable for private dependency inventories.

The separate `--scope build` validates the same static backend and hash-pinned
inventory profile as [the build driver](BUILD_ENVIRONMENT.md), then audits every
declared build-tool name/version. It does not read the runtime lock, export
runtime dependencies, install build tools or execute a backend. No unresolved
markers, private URLs or unhashed requirements are admitted. The audit does not
download and check the tool wheels' hashes or prove the declared inventory is
transitively complete: those are separate build-driver checks. A clean build
audit cannot clear a runtime advisory or establish an installed-environment result.

| Exit | Recorded status | Meaning |
|---|---|---|
| 0 | `no_known_vulnerabilities` | Exact selected inventory was checked; no advisories returned in this environment |
| 1 | `known_vulnerabilities` | Known findings exist, including findings with no fixed version |
| 2 | `incomplete` | Export/tool/network/timeout/report inconsistency or changed input prevented a usable audit |

The new mode-0700 output directory contains source input snapshots, requirements, selected
`inventory.json`, raw `pip-audit.json`, exact reconciliation `coverage.json`,
stage logs, and `audit-record.json`. The record captures Python/platform,
execution time, input/report SHA-256 hashes, counts and exit codes. Hashes bind
retained files; they are not signatures or independent timestamps. Each tool
stage has a four-minute timeout; runtime stages are export, inventory, advisory
audit and coverage reconciliation. Build mode omits export. Both modes retain
`pyproject.toml`; runtime retains `uv.lock`, while build retains both build
requirement files. Every snapshot must still match the checkout before success.
Review logs before sharing them. Detailed marker
environment values are retained for reproducibility, not machine/user identity.

Missing packages, unexpected replacements, changed versions, normalized duplicate
names and skipped packages cannot pass as clean. Package names/versions use PyPA
normalization rather than ad hoc string matching. Unsupported export options,
URLs, extras, wildcards, unpinned requirements, duplicate active pins and unknown
marker context fail closed. The input/output hashes are rechecked before success.
These checks do not prove uv's export or the advisory service correct; they prevent
an incomplete report from silently standing in for the declared exported inventory.

## Offline reviewer replay

Use a trusted copy of the reviewer scripts, Python 3.11+ and an already approved
environment containing **packaging==26.3**:

```sh
python -B -I scripts/verify_dependency_audit.py /absolute/retained-audit
python -B -I scripts/verify_dependency_audit.py /absolute/retained-audit --source .
```

This reads the bundle without modifying it, contacting advisory services,
launching subprocesses, installing packages or importing code from the bundle.
It emits a verification summary to stdout. The optional `--source` checks exact
retained configuration inputs against a checkout, not the entire source revision.
Without that option, `source_inputs_match` is null, never an implied match.

The verifier reconstructs selected packages and inactive-marker counts from
retained requirements using the **complete recorded marker environment**, not
the reviewer's current machine. PyPA's
[explicit marker environment](https://packaging.pypa.io/en/stable/markers.html)
API allows cross-platform replay without claiming a fresh cross-platform audit.
Partial contexts, inconsistent Python versions and record/environment conflicts
are rejected. Ordinary audit-time coverage still requires the running environment.

It also validates source snapshots, the supported public lock/build profile,
all declared digests, exact package/version report coverage, raw finding counts,
stage exit codes and final status. Selected runtime packages must exist in the
retained public lock. Build requirements must exactly match the validated build
inventory. Merely recomputing a hash around a false summary is insufficient:
derived inventory, coverage and count claims must reconstruct.

| Replay exit | Meaning |
|---|---|
| 0 | Internally consistent retained audit, with no findings in that retained response |
| 1 | Internally consistent retained audit **with known findings** |
| 2 | Incomplete, altered, unsupported or inconsistent evidence; not a clean result |

There is deliberately no claim of freshness, authenticated issuer, trusted
timestamp or actual execution. Someone replacing a complete self-consistent
unsigned bundle can replace its claims. Runtime export completeness and build
transitive dependency closure are not independently resolved. A replay does not
verify downloaded wheel bytes, absence of malicious packages or deployment
safety. Logs and unrelated bundle files are not verified; review them before
sharing. Trusted filesystem ancestors and quiescent bundles are required.

The CI follow-up uses `uv tool run --offline` with the audit's cached tools,
then runs the verifier with `-B -I`. Missing cached tools fail rather than download.
Both finding and incomplete results remain nonzero, with the summary retained
beside existing diagnostics. Older audit directories lacking source snapshots
or an explicit inventory kind are unsupported; do not fabricate missing evidence.

This applies the expectation-checking principle described in
[SLSA verification guidance](https://slsa.dev/spec/v1.2/verifying-artifacts);
these unsigned maintenance reports are **not SLSA provenance or a SLSA level**.

## Scope and limits

Environment markers are evaluated for the **running Python and operating system**.
“All extras” does not mean every version or platform in the universal lockfile
was checked. The separate GitHub workflow configures independent runtime/build
jobs for Linux Python 3.11, 3.12 and 3.13, retains reports even on failure, and has
read-only repository permissions. A runtime failure does not cancel the build
audit, or vice versa. Build-lock and shared build-profile changes trigger both.
It runs on relevant dependency/audit pull-request and main-branch changes or
manual dispatch. It does not alter release permissions or branch protection;
do not configure a path-filtered job as a universally required status check.

Results depend on the advisory service and its cache/database coverage. A clean
result is not proof of safety, absence of malicious packages, reachability
analysis, a complete SBOM, or an authorization to operate. It excludes the
project itself, system packages, container bases, model weights, browser/CDN
assets and the audit tool's own dependency closure. Do not replace the existing
tests, source review, Dependabot or release verification with this check.
Re-run for the intended deployment interpreter/platform and approved extra set.

## Local observation — 19 November 2026 (America/Chicago)

The [November 30 follow-up](VERIFICATION_2026_11_30.md#follow-up-automated-build-advisory-evidence)
reran runtime audits with exact 89/53 coverage and the same one/zero finding
counts, and automated build audits with exact 6/1 coverage and no known findings.
The observations below remain the historical November 19 record.

The checked source branch, not the remote default branch or PyPI release:

- LureBench on macOS arm64/Python 3.13.15: **89 packages**, one advisory,
  zero skipped packages. Accelerate 1.14.0 is affected by
  [GHSA-4j2p-28q2-5m79](https://github.com/advisories/GHSA-4j2p-28q2-5m79);
  no patched version was listed at the time of checking.
- LureScope on macOS arm64/Python 3.12.13: **53 packages**, no known
  vulnerabilities returned, zero skipped packages.

The exact-coverage follow-up independently selected **89/53** packages and matched
all **89/53** audit identities/versions with no missing, unexpected or mismatched
entries. Inactive marker lines are not packages checked: they remain outside this
environment's result. The Accelerate finding remains present, not suppressed.

The marker and requirement interpretation uses the primary
[PyPA requirements](https://packaging.pypa.io/en/stable/requirements.html) and
[marker](https://packaging.pypa.io/en/stable/markers.html) APIs. This is inventory
reconciliation, not a CycloneDX/SPDX SBOM or a declaration of government compliance.

Accelerate is an optional LureBench `llamaguard`/`all` dependency, not part of
its standard-library core. The built-in detector's default refusal to load an
unreviewed upstream checkpoint is a boundary, **not a dependency fix**. Do not use
untrusted checkpoints, enable unsafe upstream loading, or install optional
research extras in an agency pilot without separate review. No advisory has been
suppressed or dismissed; the all-extras audit should remain red while the finding
is applicable. Reassess against upstream evidence before changing this policy.

At this local check the remote repositories still had open Dependabot alerts;
the local lockfile fixes and this workflow have not been pushed. Live GitHub
workflow results, other OS results, and future advisory status are not claimed.
