# Private reference-label review bundle contract

Unreleased local implementation contract. Existing report formats, source
calculations and the separate nine-file operational-group bundle are unchanged.
This bundle is private source replay, not a supplier handoff or browser upload.

## Fixed interface

New stdlib-only `lurebench.label_review` exports:

```python
export_label_review(dataset, baseline_plan, baseline_outcomes, candidate_plan,
                    candidate_outcomes, evidence, report, output, *, kind,
                    include_private_source=False)
verify_label_review(bundle, *, kind)
```

`kind` is exactly `sensitivity` or `rates`, required in both interfaces. It selects
the existing `compare_label_sensitivity` or `compare_label_rates` implementation.
Do not infer code, paths, profiles or execution from supplied JSON. There are no
new calculations, models, providers, credentials, network requests or downloads.

CLI: `export-label-review` takes the six named source options from
`label_sensitivity.SOURCE_NAMES`, `--report`, `--out`, required `--kind` and the
explicit `--include-private-source` flag. `verify-label-review` takes `--bundle`
and required `--kind`. Return 0 for exact reconstruction, 1 for readable bounded
report/manifest mismatch, and 2 for invalid arguments, invalid sources, unsafe
layout, access/size failures or failed publication. Export rejects a mismatched
report before creating output (exit 2). No raw inputs or exception text in CLI
errors. Verification does not write retained files or change modification times.
Normal filesystem reads can update access times.

## Eight fixed files

1. `dataset.jsonl` (64 MiB)
2. `baseline-plan.json` (64 KiB)
3. `baseline-outcomes.json` (16 MiB)
4. `candidate-plan.json` (64 KiB)
5. `candidate-outcomes.json` (16 MiB)
6. `evidence.json` (16 MiB)
7. `report.json` (16 MiB)
8. `manifest.json` (16 KiB)

Source limits reuse existing constants. Existing semantic limits still apply.
Reports and manifests may be empty/malformed bounded bytes: those are mismatch,
not a successful replay. Sources must be valid. There is no archive extraction.
No extra/missing entries, directories, symlinks or other nonregular files.
Check nonsymlink bundle/root parent and POSIX private mode bits using existing
bounded-file conventions. Trusted quiescent directory ancestors remain required;
no hostile-filesystem, complete ACL or atomic-snapshot guarantee is made.

## Manifest and bounded return values

Canonical JSON encoding is the existing `predictions._json_bytes` encoding.
Exact manifest keys: `schema`, `kind`, `contains_private_source`, `files`,
`limitations`. Schema is `lurebench-label-review-bundle-v1`; kind is the explicit
requested kind; privacy marker is literal true. `files` maps the seven fixed
source/report names (not the manifest itself) to exact `bytes` and `sha256` fields.
No original paths, timestamps, reviewer names, message text or commands.
`LIMITATIONS` is a module constant; its exact canonical array is checked on replay.

Verification returns schema `lurebench-label-review-verification-v1`, kind,
`matches_replay`, `manifest_matches`, `report_matches`, `records`,
`trials_per_record`, `manifest_sha256`, `report_sha256`, and `limitations`.
Counts come from the reconstructed count report (nested `reference_report` for
rates). All returned counts/digests may still be identifying; nothing is declared
anonymous, approved, source-authenticated, clinically or operationally effective.

Export returns schema `lurebench-label-review-export-v1`, kind,
`matches_replay: true`, `files: 8`, total `bytes`, `records`,
`trials_per_record`, `manifest_sha256`, and `limitations`.

## Capture, publication and replay

Capture bounded exact originals, stage them in a private temporary directory,
reconstruct through the selected existing producer, compare exact report bytes,
then reread originals and reject ordinary changes. Export requires literal true
acknowledgement even for synthetic data. Output must not exist and its trusted
parent must exist. Create output mode 0700/files 0600 on POSIX using existing
exclusive-publication helpers; write manifest last and verify the finished bundle,
including agreement of its manifest digest with the one captured for export.
A failed publication may leave a private partial directory; never overwrite,
silently regenerate supplied evidence, or remove user evidence to repair it.

Verify solely from the eight files after relocation. Validate layout before and
after capture, reconstruct in private temporary staging, compare exact supplied
manifest/report bytes with expected canonical bytes, recapture and reject changes.
A consistently rewritten source/report/manifest can pass. These are unkeyed byte
bindings, not authentication, trusted time, reviewer independence or execution
proof. Sensitivity bounds remain finite marginal assumptions, not confidence
intervals or permission to waive incomplete-review stop conditions.

## Acceptance

Test both kinds, all source bindings, malformed/mutated data, byte/type exactness,
private publication, source relocation, no source modifications, installed-wheel
use without model frameworks, extracted-source tests, and the old bundle unchanged.
The original consumer profile v4 added four checks to the existing nine: count
sensitivity, conditional rates, private label review and private trial review.
Profile v5 retains all 13 and adds the [finite audit](FINITE_AUDIT.md) check.
Missing public producer capabilities must still fail the gate, never be skipped
into a compatible result or silently repaired.
