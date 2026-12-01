# Wheel integrity gate

This is an **unreleased, local-build check**, not a government certification,
publisher-authentication check, SLSA level or permission to install untrusted code.
Run it with a trusted checkout and freshly built artifact:

```sh
python scripts/check_wheel_integrity.py dist/lurebench-0.11.0-py3-none-any.whl --package lurebench
python scripts/check_mandate_wheel.py dist/lurebench-0.11.0-py3-none-any.whl --package lurebench
```

Replace lurebench with this repository's package name. The first command prints a
JSON report and exits 0 only on success, otherwise exits 1 without a success
report. It does not extract, import, install, fetch, modify or execute wheel code.
The artifact digest in the report hashes the same bounded byte snapshot that
was examined. Use that digest when associating the report with an artifact.

## What is checked

- Filename, distribution directory, METADATA name/version/Python requirement and
  the checkout's static project identity agree.
- WHEEL declares exactly one version 1.0, purelib true and py3-none-any tag.
- Entry points exactly match the static project declarations, without inherited
  INI defaults or duplicate entries.
- Every member appears exactly once in RECORD, with its exact SHA-256 URL-safe
  unpadded digest and decimal size. RECORD itself has empty hash/size fields.
- No duplicate/case-colliding paths, file/parent collisions, traversal, control
  characters, Windows reserved basenames, encrypted members, symlinks or
  unexpected installation roots are accepted.
- Files live under the package, the allowed metadata files, or (Scope only) its
  data/share/lurescope subtree. Startup-hook .pth files, native extensions and
  transient/credential filenames are rejected. Every packaged Python source must
  exist and match bytes in the checkout.
- The archive snapshot is at most 64 MiB; at most 10,000 members, 16 MiB per
  expanded member and 128 MiB total expanded bytes are accepted.

This deliberately narrower profile accepts these repositories' current unsigned
stable-version pure-Python wheels. It is **not a general wheel-format validator**:
valid signed wheels, build tags, prereleases, other compression methods, new
metadata files or native-wheel layouts require a reviewed profile change. The
byte limits do not impose OS CPU/memory/time quotas; ZIP metadata parsing still
uses Python's zipfile library. Use trusted local build outputs, not this helper
as an archive-upload service.

## Why both gates remain

The existing source gate proves that selected required code, schemas and
reference inputs survived packaging. Synthetic regressions show it alone
accepts an added top-level startup-hook file and a damaged RECORD hash.
The integrity gate rejects those cases, but does not independently establish
that every required resource was included. Run **both**, followed by installed
smoke tests. The CI and low-privilege release build job now do so before
attestation/upload/publishing. Remote workflow execution is not claimed.

A self-consistent wheel can still contain malicious source or inaccurate
dependency/license metadata. This check does not validate all Requires-Dist
semantics, model contents, safety, reproducible builds or trusted builder
identity. An attacker can recompute RECORD. Consumers must separately verify
provenance signatures, expected repository/workflow/revision and subject digest
against their own trust policy; a checksum alone is not authentication.

## Static release identity

The separate `scripts/verify_release.py vMAJOR.MINOR.PATCH` gate now parses
`pyproject.toml` with Python's TOML parser rather than text splitting. It requires
one static project identity, one literal package version declaration, one matching
CFF version scalar, one matching static README badge URL and one changelog heading
for that version. Duplicate/reassigned versions and dynamic identity fail closed.
Source files are read with a 1 MiB limit and package code is never imported.
CLI failures exit 1 with a fixed category, without dumping source or a traceback.

This is a narrow trusted-source consistency check. CFF uses the repositories'
simple block-style version scalar; it is not a complete YAML/CFF or Markdown
validator. Static AST checks do not prove that arbitrary runtime code cannot
mutate a version indirectly. Consistency of the existing 0.11.0 strings neither
publishes a release nor makes unreleased code equivalent to public 0.11.0.

The portable-check driver also runs the wheel integrity gate, retaining its JSON
and stderr, before installation. Failure prevents the install stage. It assumes
trusted, quiescent local inputs; it is not an atomic check-and-install protocol.

## Format references

The [PyPA project-metadata specification](https://packaging.python.org/en/latest/specifications/pyproject-toml/)
defines static and dynamic identity fields. Python's
[TOML parser documentation](https://docs.python.org/3/library/tomllib.html)
also recommends bounding untrusted input; these gates operate on trusted local
checkouts, not arbitrary upload endpoints.

The [PyPA wheel specification](https://packaging.python.org/en/latest/specifications/binary-distribution-format/)
defines RECORD and installation layout. Our SHA-256-only, unsigned profile is
stricter than the general format.
[SLSA artifact verification](https://slsa.dev/spec/v1.2/verifying-artifacts)
requires trusted identities, signatures and expected provenance values; none
of those properties is inferred from this local integrity report.
