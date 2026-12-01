# External prediction workflow — local verification, 8 November 2026

This is an unreleased, uncommitted source milestone on
`feat/lurepermit-lurerange`, not a release, hosted deployment or remote CI result.
Research and future work are in [the community roadmap](COMMUNITY_RESEARCH_ROADMAP.md).
The workflow and trust boundary are in [external predictions](EXTERNAL_PREDICTIONS.md).

## Scope

Added complete offline prediction preparation/import/reproduction, an included
JSON Schema, an end-to-end synthetic tutorial, installed-package smoke coverage,
and task-first README navigation. The companion renders import counts and byte
bindings without claiming authentication or detector quality. No provider calls,
model downloads, dependency updates or historical report/cache rewrites occurred.

## Results

- Producer full checkout: **2,653 passed, 46 skipped**, 15 existing warnings.
- Consumer full paired Python 3.12 dev/viz checkout: **1,806 passed**, 16 existing
  warnings. Browser: **110 passed**. Distinct paired Python/browser total:
  **4,569 passes**, not counting repeated interpreters or package checks.
- New prediction suite: **66 passed** on Python 3.11 and 3.13, including strict
  schema/input validation, file limits, symlink/FIFO rejection, zero versus null,
  duplicate-text conflicts, forced cache-key collisions, no-overwrite writes,
  injected persistence failures, exact replay and deterministic tutorial outputs.
- Package-contract tests require the new schema and reject missing/stale copies.
  The first full run exposed four old fixture assumptions; updating fixtures and
  adding schema cases resolved them before the full passing rerun.
- Built producer/consumer wheels and source distributions pass exact-source
  gates; producer wheel includes the interchange schema and module. The consumer
  browser archive gate now covers its new producer-generated receipt fixture.
- Installed producer smoke runs outside the checkout with `-I -S` and optional
  imports blocked, covering import, replay, tampering and packaged schema.
  Installed consumer browser/import, model/proof and authentication/upload
  checks pass. Actual producer tutorial bytes match the consumer fixture and
  both its import and comparison views accept the outputs.
- Ruff, whitespace, offline lock checks and browser content stamps pass. The
  existing dependency locks still resolve 112 producer / 57 consumer packages.

Final archive runs completed on 9 November: producer **2,647 passed / 52 skipped**
(six extra skips for datasets intentionally outside the archive), consumer
**1,806 passed**. Consumer collection initially failed because an older temporary
environment had lost its venv metadata; a new isolated, offline, locked dev/viz
environment resolved this. Explicit import-path assertions confirmed both
extracted source trees were used. Subsequent edits affect README/docs only.

Artifacts/logs: `/private/tmp/lure-community-20261108.kb4agE` (local temporary
verification files, not committed benchmark data).

## What was not established

No native vendor export adapter, live vendor compatibility, independent pilot,
real detector performance improvement, scientific validity, compliance or safety
claim was tested. No fresh Docker experiment, paid model evaluation, main-branch
merge, release, deployment or remote CI run occurred. Existing skipped tests and
warnings are not counted as passes. The continuous improvement goal was not
resumed; this is a discrete research-and-implementation request.
