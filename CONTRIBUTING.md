# Contributing to LureBench

For high-impact work, start with the
[community research roadmap](docs/COMMUNITY_RESEARCH_ROADMAP.md). External-score
adapters need licensed synthetic fixtures, explicit positive-class semantics,
complete ID coverage and documented trial/error handling. Do not submit private
messages, keys or unredacted prediction exports in issues or pull requests.

Thanks for helping build an open benchmark for AI-generated fraud detection.

## Ground rules

LureBench is a defensive project. Contributions must serve detection, evaluation,
or measurement. We do not accept tooling to generate, personalize, or deliver
fraud campaigns, live malicious infrastructure, or real personal data.

All contributed fraud samples must be **defanged** per [DATA.md](DATA.md): URLs to
`<<link>>`, contacts to `<<contact>>`, no real PII or working payment details.

## Ways to contribute

- **Detectors.** Add a `Detector` subclass under `lurebench/detectors/` and
  register it in `lurebench/detectors/__init__.py`. Heavy dependencies must be
  imported lazily inside `__init__` and declared as an optional extra in
  `pyproject.toml`, so that `import lurebench` stays dependency-free.
- **Data shards.** Propose a dataset shard with a datasheet: typologies,
  generators, languages, provenance, license, and how it was labelled.
- **Development regressions.** Contribute original, defanged synthetic cases using
  the [regression workflow](docs/COMMUNITY_RESEARCH_ROADMAP.md#development-regression-cases-unreleased).
  Preserve family relationships and declare licensing and label-review status.
  These are development tests, not fresh held-out evidence.
- **Metrics / harness.** Keep the core pure-Python and free of required
  third-party dependencies.

## Development

[Generated-input checks](docs/GENERATED_INPUT_TESTS.md) use pinned optional test
tools and synthetic data. Keep minimized failures as ordinary regression tests;
do not add private messages, cache contents or credentials to test corpora.

The [portable offline core matrix](docs/PORTABLE_CORE.md) checks trusted installed
wheels outside the checkout across three OS labels and Python 3.11–3.13. Its
narrow stdlib-only scope is not full-platform or private-permission validation.
Report actual runner results rather than inferring support from configuration.

```bash
uv sync --extra dev --extra train
uv run pytest
uv run ruff check .
```

CI uses `uv 0.12.3` and `uv sync --locked`. If a dependency changes, run
`uv lock`, review the package and hash changes in `uv.lock`, and commit the
updated lockfile with the manifest change.

### Source-distribution reproduction

Default `pytest` discovery is restricted to `tests/`, so a backend's temporary
source tree and local scratch experiments are not collected. Explicit paths
still work; `pytest .` deliberately opts out of that default scope. Documentation
checks likewise enumerate first-party roots, including the blog where present.
Put maintained tests under `tests/`, and review the archive inventory when adding
a new first-party input directory. Run only one package build per checkout at
a time; this does not make arbitrary concurrent source edits/builds safe.

After building, check the archive against this checkout:

```bash
uv build
uv run python scripts/check_source_distribution.py dist/lurebench-*.tar.gz --package lurebench
```

The standard-library checker compares selected code, tests, fixtures, scripts,
schemas, public documentation/assets, and workflow inputs byte-for-byte. It
refuses missing/stale inputs, duplicate or noncanonical member names, links and
special files, transient/credential filenames, and configured archive-size
limits. It reads without extraction or execution. This is not publisher
authentication, a general secret scanner, or a sandbox for untrusted archives.

CI also runs the tests from the locally built source distribution outside the
checkout, using the already-provisioned test environment. Optional dependencies
and deliberately unbundled datasets can still cause documented skips. To repeat
that check for a **trusted local build** after the archive gate passes:

```bash
source_test_python="$(pwd)/.venv/bin/python"
source_test_root="$(mktemp -d)"
tar -xzf dist/lurebench-*.tar.gz --strip-components=1 -C "$source_test_root"
(cd "$source_test_root" && "$source_test_python" -m pytest -q)
```

Running tests executes code: do not substitute an unreviewed downloaded archive.
The release build performs the source and wheel gates before handing artifacts
to publishing jobs, without adding release authority to the build job.
See [pytest discovery guidance](https://docs.pytest.org/en/stable/explanation/goodpractices.html#conventions-for-python-test-discovery)
and [setuptools source inclusion](https://setuptools.pypa.io/en/latest/userguide/miscellaneous.html).

A new detector should come with a test that at least constructs it (or asserts a
clean error when its extra is absent) and runs it over the sample shard.

### Real container identity regression

The normal Python suite uses deterministic Docker/Podman command-contract tests.
Additional tests require explicit Docker opt-in and the reviewed synthetic
fixtures below; they are not real fraud detectors or benchmark-quality monitors.
The existing Linux container CI job builds and runs them automatically.

```bash
docker build --pull=false --network none --build-arg PROBE_SCORE=0.125 --tag lurebench-identity-probe:original tests/fixtures/container-identity
docker build --pull=false --network none --build-arg PROBE_SCORE=0.875 --tag lurebench-identity-probe:replacement tests/fixtures/container-identity
LUREBENCH_TEST_DOCKER=1 uv run pytest -q tests/test_container_identity_docker.py
```

Choose unused tags; `LUREBENCH_IDENTITY_ORIGINAL` and
`LUREBENCH_IDENTITY_REPLACEMENT` override the two fixture names. Image building
can resolve the pinned base through the configured builder; the test itself
uses only already-present images, with `--pull never`. It retags a unique
temporary alias after adapter construction, checks response markers and the
daemon's actual `.Image`, then verifies restart and deliberate new admission.
It also sends SIGSTOP only to its owned synthetic workload and verifies both
normal close and response timeout remove the daemon container despite TERM being
unable to complete. The test wrapper adds a separate ownership label for fixture
cleanup; it does not change production image selection or isolation options.
Cleanup only removes that alias and exact ownership-labelled synthetic
containers; it never prunes or deletes the supplied fixture/base images. Do not
run the check against unreviewed images or a shared untrusted daemon. Podman's
CLI format is contract-tested separately; this Docker check is not Podman
runtime verification.

## Adding a detector: checklist

1. Subclass `Detector`, set `name` and `task` (`fraud` or `provenance`).
2. Return `P(positive)` in `[0, 1]` from `score`, or `None` to abstain.
3. Lazy-import heavy deps; raise a helpful `ImportError` with the install hint.
4. Register in the `_LAZY` or `_EAGER` map.
5. Add a test.
