# Portable offline core checks (unreleased)

A package that installs is not necessarily a package whose evidence can be
reproduced on another operating system. This narrow workflow tests the **installed
local wheel**, outside the checkout, in an isolated `python -I -S` interpreter.
It does not import site packages, call a model or contact a service.

## Scope

| Package | Finite checks |
|---|---|
| LureBench | Strict JSON and Unicode round-trip/rejection; bounded byte-exact file intake; all 33 packaged LureEval semantic vectors; report overwrite refusal; analytic binomial tiny/subnormal-tail references; Unicode cache restart |
| LureScope | Its own strict JSON and Unicode round-trip/rejection; bounded byte-exact file intake, including Unicode paths, CRLF bytes, empty/oversized inputs and directory rejection |

The Scope check deliberately does **not** import the producer or the API.
It cannot replace the [full source tests](../CONTRIBUTING.md), installed operational
checks, dependency audits, browser suite, or a coordinated producer/consumer
release. LureBench's analytic numerical probes cover selected values, not every
parameter or an independent full statistical validation.

The workflow configures Python 3.11, 3.12 and 3.13 on `ubuntu-24.04`,
`macos-15` and `windows-2025`. These labels follow
[GitHub's hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
Jobs are read-only, actions are commit-pinned, checkout credentials are not
persisted, and no project dependencies or extras are installed. Build tooling
may be downloaded; the smoke itself forbids Python-audited socket/process calls.
This is **not an OS-enforced sandbox** and accepts only trusted local builds.

This is configured coverage, **not a claim that remote jobs have already passed**.
Consult the actual run and its retained report for the measured Python, OS and
architecture. Explicit runner labels do not pin every image update. The current
local verification is macOS; other systems need their real CI results.

## Reproduce locally

Build into a fresh directory containing exactly one wheel:

```text
uv build --wheel --out-dir portable-dist
python scripts/run_portable_check.py --package lurebench --wheel-dir portable-dist --out /absolute/new/outside-checkout/portable-check
```

Choose an existing trusted parent and a **new output directory outside the
checkout**. On Windows use an appropriate absolute path, for example
`C:\\Users\\YOUR_USER\\AppData\\Local\\Temp\\lure-portable-check`.
The driver refuses an existing output or ambiguous wheel directory. It installs
only that wheel using `uv pip install --no-index --no-deps`, then runs the child
with isolated imports and no site packages. Installation is code distribution,
not permission to inspect or run untrusted wheels.

A zero exit indicates these finite checks passed. On failure retain
`install.stdout.txt`, `install.stderr.txt` and, if the child ran,
`report.json` / `check.stderr.txt`. An empty report is not a pass. CI retains
only JSON/text diagnostics for 14 days, not the installed tree. Logs describe a
synthetic check and local installation paths; review them before sharing.
The report contains software/platform information, not hostnames or real inputs.

## Security and support limits

No full Windows service, Windows ACL, file ownership, symlink-race, POSIX private
permission, Docker/Podman, Unix socket, provider or detector support is established.
Python's [chmod documentation](https://docs.python.org/3/library/os.html#os.chmod)
explicitly distinguishes Windows behavior: POSIX mode bits must not be presented
as a Windows access-control guarantee. Operators still need trusted directories
and separately reviewed OS permissions.

No government certification, authorization, FIPS validation, deployment readiness,
or real-world detection claim follows. A useful community contribution is an
independent reproduction of a supported check with a small synthetic failing
fixture, exact version and OS—not sensitive operational data.
