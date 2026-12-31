# Contributing to LureBench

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
- **Metrics / harness.** Keep the core pure-Python and free of required
  third-party dependencies.

## Development

```bash
uv sync --locked --extra dev --extra train
uv run pytest
uv run ruff check .
```

CI uses `uv 0.12.3` and `uv sync --locked`. If a dependency changes, run
`uv lock`, review the package and hash changes in `uv.lock`, and commit the
updated lockfile with the manifest change.

After `uv build` into a clean `dist/`, run
`LURE_DIST_DIR=dist uv run --frozen pytest -q tests/test_distribution_dependencies.py`.
This compares each extra's active project requirements to the wheel and
source archive on the current platform for Python 3.10–3.13. The check
does not resolve transitive dependencies or inspect existing installations.

To check Llama Guard with real libraries on Python 3.11+, use a disposable
environment. This installs Torch but needs no model download, GPU or token:

```bash
LUREBENCH_TEST_GUARD_CPU=1 uv run --locked --extra dev --extra llamaguard \
  pytest -q tests/test_llama_guard_cpu_stack.py
```

A new detector should come with a test that at least constructs it (or asserts a
clean error when its extra is absent) and runs it over the sample shard.

## Adding a detector: checklist

1. Subclass `Detector`, set `name` and `task` (`fraud` or `provenance`).
2. Return `P(positive)` in `[0, 1]` from `score`, or `None` to abstain.
3. Lazy-import heavy deps; raise a helpful `ImportError` with the install hint.
4. Register in the `_LAZY` or `_EAGER` map.
5. Add a test.
