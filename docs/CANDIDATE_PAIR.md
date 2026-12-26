# Hand off a reviewed LureBench wheel to LureScope

This offline rehearsal distinguishes the **candidate you tested** from the
**producer LureScope locks**. A version string alone cannot identify either.

## Build and hand off the producer

From the reviewed LureBench checkout, use the [pinned build environment](BUILD_ENVIRONMENT.md)
(Python 3.11–3.13, uv 0.12.3) and an approved local tool wheelhouse. Choose
new work and output directories under trusted parents, with work outside the checkout.

```sh
python -B -I -S scripts/build_locked.py --wheelhouse "$WHEELHOUSE" \
  --work-dir "$WORK" --out-dir "$OUT"
```

Require a successful build and a complete `$WORK/build-record.json` matching
the outputs. Hand off the exact wheel and reviewed revision. Obtain
`BENCH_SHA256` (64 lowercase hex digits) through a separate approval channel.
Neither hashing the received wheel nor copying its [integrity report](WHEEL_INTEGRITY.md)
or build record establishes approval.

## Verify before first import

Use a trusted interpreter outside `TARGET`, the single fresh `--target` directory
already populated with both reviewed wheels, without dependencies or bytecode.
Only the packages, their `.dist-info` directories and optional `share/lurescope`,
`bin` and `.lock` belong there. Set `BENCH_WHEEL` to the exact wheel path and
require `status: match` from the [installation check](BUILD_ENVIRONMENT.md#check-a-fresh-installation-before-first-import):

```sh
python -B -I -S scripts/check_installed_wheel.py \
  --package lurebench --root "$PWD" --wheel "$BENCH_WHEEL" \
  --expected-sha256 "$BENCH_SHA256" --site-packages "$TARGET"
```

Still in LureBench, point `SCOPE_ROOT` at the reviewed LureScope checkout.
Supply its candidate wheel and separately approved pin too:

```sh
python -B -I -S "$SCOPE_ROOT/scripts/check_candidate_pair.py" \
  --bench-root "$PWD" --scope-root "$SCOPE_ROOT" \
  --bench-wheel "$BENCH_WHEEL" --scope-wheel "$SCOPE_WHEEL" \
  --bench-sha256 "$BENCH_SHA256" --scope-sha256 "$SCOPE_SHA256" \
  --installed-root "$TARGET"
```

The pair check verifies both installations without importing the target by
default. Append `--probe-reviewed-pair` only to execute the synthetic v5 check
after both installations match and the layout passes.

If the version and filename match but the verified producer digest differs
from LureScope's PyPI wheel in `uv.lock`, the wheels contain different bytes.
The requested probe can still report `supported` for the candidate, but
`lock_wheel_matches` is false and the command exits 1. That result says
nothing about v5 support in the locked wheel. The rehearsal neither authenticates
the wheels nor authorizes a release. Keep the lock, compatibility and
[release gates](RELEASING.md) in force.
