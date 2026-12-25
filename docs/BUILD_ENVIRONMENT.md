# Hash-pinned build-tool environment

Unreleased source-branch workflow. Existing public 0.11.0 artifacts are unchanged.

The runtime `uv.lock` does not pin isolated build tools. These repositories now
have a separate `build-requirements.in` backend selection and a complete
`build-requirements.txt` inventory with exact versions and SHA-256 hashes.

## Build a reviewed checkout

Use Python 3.11–3.13 and **uv 0.12.3**. Both output directories must be new; the
work directory must be outside the source tree, under an existing trusted parent.

```sh
python scripts/build_locked.py \
  --work-dir /absolute/private/build-work --out-dir dist
```

The setup stage installs only the pinned build tools, from wheels, into a fresh
virtual environment. Dependency resolution remains enabled: an omitted transitive
requirement must fail hash checking rather than being silently ignored. The
driver reconciles the exact installed name/version inventory before building.

It then uses that interpreter with `uv build --no-build-isolation --offline
--no-sources`. Here, disabling automatic isolation means using the separately
prepared build environment—not the developer's ambient environment. Python/uv/pip
environment overrides are removed and configuration discovery is disabled.

Wheel integrity, exact packaged-source and source-distribution checks must pass
before artifacts are copied into the deliverable directory. No runtime dependency,
package version, release or public service is changed.

## Offline tool supply

Prepare an organization-reviewed wheelhouse containing every locked build tool.
With a trusted pip installation, the network-enabled preparation command is:

```sh
python -m pip download --require-hashes --only-binary=:all: \
  -r build-requirements.txt --dest /absolute/approved-wheelhouse
```

Then build using only that local package supply:

```sh
python scripts/build_locked.py --wheelhouse /absolute/approved-wheelhouse \
  --work-dir /absolute/private/offline-build-work --out-dir offline-dist
```

This disables installer/index resolution over the network. It is **not an OS
network sandbox**: backend/project hook code executes locally and must be trusted.
Never run untrusted build code with release credentials.

## Evidence and limits

The private work directory retains configuration snapshots, per-stage stdout and
stderr, installed inventory and `build-record.json`. A complete record hashes
the three configuration inputs and final artifacts. Execution failures retain an
incomplete record and stage category; preflight failures occur before directory
creation. Logs can contain local paths and build diagnostics; apply access and
retention controls.

Stages have a 300-second subprocess timeout. This is not a process-tree sandbox,
OS resource quota, atomic snapshot or protection against malicious code. Use
quiescent source and trusted filesystem ancestors. Copy failures can leave a
partial deliverable directory. Do not consume outputs unless the command succeeded
and the complete record matches their hashes. Existing directories are not reused,
overwritten or deleted.

CI, release artifact construction and portable-core builds use the driver and
retain diagnostics. This does **not** pin every bootstrap/test tool, other
editable installs, Python, OS, uv binary, compiler or container. Ordinary
`pip install`, `uv sync` and `uv build` outside the driver retain their existing
behavior. Other OS/build variables are retained. No remote CI execution,
hermeticity or independent reproducibility is claimed.

Runtime lockfile SBOMs/advisory audits do not cover this separate build inventory.
Audit it separately with `python scripts/audit_dependencies.py --scope build --out
/absolute/private/new-build-audit`; see [advisory evidence](DEPENDENCY_AUDIT.md).
The November 30 build-tool advisory lookup found no known
findings among six Bench packages and one Scope package. That is dated evidence,
not a guarantee or clearance of runtime findings. Hashes bind selected bytes;
they do not authenticate publishers or establish government compliance.

## Check a fresh installation before first import

Disable bytecode compilation at install time. Keep storage quiescent and
parent directories trusted and stable. From the reviewed checkout, run **one**
example with a trusted Python 3.11+ outside the installation. Set `WHEEL` to
the wheel path and `PIN` to an independently protected SHA-256 (64 lowercase
hex digits), never a digest computed from the wheel under review.

```sh
# POSIX venv: adjust the Python version to match the installation.
VENV=/absolute/private/venv
python -B -I -S scripts/check_installed_wheel.py \
  --wheel "$WHEEL" --expected-sha256 "$PIN" --package lurebench --root "$PWD" \
  --site-packages "$VENV/lib/python3.11/site-packages"

# Alternative: use the directory passed to uv pip install --target.
TARGET=/absolute/private/target
python -B -I -S scripts/check_installed_wheel.py \
  --wheel "$WHEEL" --expected-sha256 "$PIN" --package lurebench --root "$PWD" \
  --site-packages "$TARGET"
```

The build gate checks packaged source against the trusted checkout. The
read-only checker uses only the standard library, with no network access or
installed package imports. It checks the pin before decoding the wheel, reruns
wheel integrity checks and compares file sizes and digests only under
`lurebench/` and `lurebench-<version>.dist-info/`. This includes `METADATA`,
`WHEEL` and `entry_points.txt`.

Installed `RECORD` must be a regular file but may be rewritten during
[wheel installation](https://packaging.python.org/en/latest/specifications/binary-distribution-format/).
Only `INSTALLER`, `REQUESTED`, `direct_url.json` and `uv_cache.json` are ignored
in `.dist-info`. The report counts matched, missing, changed and unexpected
entries without listing paths or installed-file hashes. Extra files (including
`.pyc`) are unexpected; an extra directory counts once without traversal. The
checker rejects symlinks and special files it encounters.

Exit **0** means `match`; **1** means `drift` or `wheel_pin_mismatch`; **2**
means invalid input, unsafe layout or failed integrity checks. A match does
not authenticate origin or verify executables or the whole environment. Check
[dependency profiles](DEPENDENCY_AUDIT.md#compare-core-and-optional-dependency-profiles-offline)
separately for names and versions, then run capability tests for behavior.

In CI the smoke test uses the digest recorded earlier by the same locked
build. This detects local build-to-install drift, not independent approval of
that build or authentication of its author. For operational use obtain the
expected digest via a separate approved channel.

## Maintenance

After reviewing the backend selection, regenerate into a temporary file:

```sh
uv pip compile build-requirements.in --universal --python-version 3.11 \
  --only-binary :all: --generate-hashes --no-header --no-annotate \
  --output-file /absolute/private/review-build-requirements.txt
```

Review every version/hash change and advisories before replacing the repository
inventory. Rerun contract tests, actual wrong-hash and missing-transitive rejection
checks, builds, source-archive tests and installed smoke tests. Both requirement
files must remain in the source distribution.

[uv's build documentation](https://docs.astral.sh/uv/concepts/projects/build/)
distinguishes frontend, backend and isolation. Its newer experimental build-hash
options are not available in the pinned frontend; this driver uses its
hash-checking installer instead.
[PyPA secure-install guidance](https://pip.pypa.io/en/stable/topics/secure-installs/)
explains the need for exact pins, complete hashing and wheel-only admission.
