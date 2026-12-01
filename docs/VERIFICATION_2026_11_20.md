# Supply-chain inventory — local verification, 20 November 2026

Unreleased local follow-up to the [19 November work](VERIFICATION_2026_11_19.md).
No publication, government certification, agency adoption or operational safety
claim is made. Existing public 0.11.0 artifacts are unchanged.

## Lock projection and schema reference

The [lockfile SBOM workflow](LOCK_SBOM.md) reconciles every declared package and
dependency edge, retains failed/incomplete stages, binds source/output bytes and
supports read-only replay. Forty-one ordinary contract tests per repository pass.
Eight separately enabled official-reference cases pass with
`cyclonedx-python-lib==11.12.0` and `jsonschema==4.26.0`. A negative reference
test showed the schema alone did not bind the `specVersion` string to 1.5; the
helper now checks that profile explicitly and rejects duplicate/nonfinite JSON.

Both actual public lock exports passed reconciliation, read-only replay and the
reference schema check: **112 components / 177 edges** for Bench and **57 / 87**
for Scope, including each local root. These counts include conditional variants
and all recorded extras/groups. They are not installed-environment counts and
must not be compared directly with the environment-selected advisory inventory.
The raw export lacks several government minimum elements; no compliance claim
or waiver of the unpatched optional Accelerate advisory is made.

## Tool-version distinction

The user's installed `/Users/imranahamed/.local/bin/uv` reports **0.11.12**.
Earlier local builds/audits used that executable; CI has been configured for
**0.12.3**. The new exporter requires 0.12.3, installed only in a temporary test
environment. Nothing upgrades or replaces the user's installation. Do not infer
identical local/CI tooling from the workflow pin. The local versions and output
hashes are retained with the new inventory artifacts.

Temporary logs/artifacts are under `/private/tmp/lure-agency-20261119.yjEY19`.

## Completed SBOM milestone verification

- Checkout: Bench **3,169 passed / 52 skipped / 15 warnings**; paired Scope
  **2,346 passed / 3 skipped / 16 warnings**.
- Extracted source archives: Bench **3,163 / 58 / 15**; paired Scope
  **2,346 / 3 / 16**. Separate pinned schema references passed **8 tests per
  archive**; generated-input references passed **6 Bench / 8 Scope**.
- Scope with its separately locked public Bench dependency: **2,286 passed /
  63 skipped / 16 warnings**. Skipped paired capabilities are not claimed to
  exist in public Bench 0.11.0.
- Builds used isolated **uv 0.12.3**. Exact source checks covered **211 wheel /
  634 source inputs** for Bench and **183 / 563**, plus **20 browser inputs**,
  for Scope. Installed producer-panel, consumer-pilot and HTTP-auth/HTML/telemetry
  smoke checks passed outside the checkouts.
- Fresh advisory audits with uv 0.12.3 reconciled **89/89** selected Bench and
  **53/53** selected Scope packages, with zero skipped packages. Bench retains
  the one unpatched optional Accelerate finding; Scope reported no known findings
  in this selected environment. Neither result is a general safety guarantee.

Artifacts: `bench-dist-sbom`, `scope-dist-sbom`, `installed-sbom`;
exact inventory evidence: `bench-lock-sbom-final`, `scope-lock-sbom-final`;
audits: `bench-audit-uv-pinned`, `scope-audit-uv-pinned`, all under the temporary
root above. This verification record was updated after those archives were built.

## Wheel integrity follow-up

The [new independent gate](WHEEL_INTEGRITY.md) checks all RECORD hashes/sizes,
installation paths and static identity/entry-point declarations. **99 contract
tests pass per repository**, including two demonstrations that the older
source-only gate accepts a startup-hook addition or corrupt RECORD while the
new gate rejects them. Both actual wheels above pass: **309 Bench members /
3,620,177 expanded bytes** and **311 Scope / 12,545,809 bytes**. Checksums are not
publisher authentication. Full checks of the follow-up are recorded when complete.
