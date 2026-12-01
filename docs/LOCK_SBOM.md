# Checked lockfile SBOM projection (unreleased)

This workflow retains a CycloneDX 1.5 inventory of the repository's **universal
public-PyPI lockfile**, including its declared dependency edges. Pinned uv 0.12.3
exports the data; a separate stdlib checker reconciles every package and edge.

It is **not an installed environment, wheel-content, container or complete
product SBOM**. Keep the build/image provenance and
[environment-selected advisory audit](DEPENDENCY_AUDIT.md) separate.
The [hash-pinned build environment](BUILD_ENVIRONMENT.md) has its own dependency
inventory; it is not part of this runtime lockfile projection.

## Generate and replay

Use a trusted checkout, Python 3.11+ and the reviewed uv 0.12.3 executable:

```text
python scripts/export_lock_sbom.py --out /absolute/new/lock-inventory
python scripts/export_lock_sbom.py --verify /absolute/new/lock-inventory
```

Choose a new directory under an existing trusted parent. Use
`--uv /absolute/path/to/uv` for a separately installed reviewed exporter.
Nothing updates an existing uv installation, project lock or dependency.
Export uses `--locked --offline --all-extras --all-groups`; stale locks fail.
Private registries, Git dependencies, non-root local packages and ambiguous
dependency versions reject before tool execution. No project/model imports,
dependency installations or network calls occur during export. Installing the
verification tools is a separate preparation step that can require network access.

The new output directory requests mode 0700 on POSIX. It retains:

- `lock-sbom.cdx.json`: exact raw exporter output.
- `coverage.json`: complete supported lock projection, source/output hashes,
  canonical graph digest, component/edge counts and explicit limitations.
- `tool-version.txt` and export logs: observed tool diagnostics.
- `failure.json`: incomplete stage/error type on failed generation, without
  a success coverage report.

Generation exits 0 on success or 2 on invalid/incomplete work. Read-only
verification exits 0 for an exact replay, 1 for a structurally valid changed
coverage record, and 2 for invalid/incomplete input. It does not repair files.
Observed input changes reject; an atomic multi-file snapshot is not guaranteed.

Timestamps and UUIDs can differ between exports: **byte-identical export is not
claimed**. Raw hashes preserve those differences; the canonical package/edge
projection is stable when declarations are unchanged. Keep output parents
trusted and manage Windows ACLs separately. This is not a sandbox for untrusted
tools, checkouts or archives, and hashes do not authenticate their author.

## Independent schema reference

The graph checker is not a full CycloneDX schema validator. Validate format
separately using the official library's bundled schemas:

```text
uv tool run --python 3.12 --from "cyclonedx-python-lib[json-validation]==11.12.0" --with jsonschema==4.26.0 python -I scripts/check_sbom_reference.py /absolute/new/lock-inventory/lock-sbom.cdx.json
```

The helper rejects duplicate/nonfinite JSON, explicitly binds version 1.5 and
blocks socket/DNS calls during validation. It reports the exact BOM hash.
A schema-valid empty inventory is **not** evidence of complete dependencies.
Both the graph and schema checks are required in the read-only
`supply-chain-inventory.yml` workflow, which retains diagnostics for 14 days.
Workflow configuration does not establish a successful remote run.

These are verification-only tools outside the project's runtime lock inventory.
Primary validator versions are pinned, not an entire transitive tool environment.
Forty-one ordinary tests cover reconciliation/orchestration, and eight optional
reference cases require the pinned validator versions.

## Meaning and limits

All recorded extras/groups and conditional alternatives are included together.
Edges therefore describe a **union**, not a single environment where every
version was installed. Explicit lock versions distinguish conditional variants;
ambiguous versionless targets reject. The checker covers package/edge identities,
not marker semantics or added license metadata. Empty/missing `dependsOn` on a
represented leaf means no edges in this lock projection, not proof that it has
no bundled, native, build-time or operational dependencies.

Bounds are 8 MiB per source input, 16 MiB per BOM, 5,000 packages and 50,000
examined declared relationships. They are not OS-enforced resource quotas.
[uv's documentation](https://docs.astral.sh/uv/concepts/projects/export/) identifies
CycloneDX export as a preview feature; pinning and contract tests are deliberate.

The [2026 SBOM minimum elements](https://www.cyber.gov.au/publication/2026-minimum-elements-for-a-software-bill-of-materials-sbom),
authored by CISA and partner agencies, call for additional data including
component licenses, producer information, artifact hashes and an author signature.
The observed export does not supply all of these. We do not fabricate missing
values or call a lockfile hash a component artifact hash. No minimum-elements
compliance, trusted provenance, vulnerability clearance, procurement eligibility
or authorization to operate is established. The unresolved optional Accelerate
finding is not removed or waived by a successful inventory check.
