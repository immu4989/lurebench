# Check installed dependency closure offline

Can the installed packages satisfy their own declared dependencies for the
selected extras? Add `--check-closure` to the source-only
[installed profile review](DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline).
The check follows the **installed** root's declarations, not the lock's edges.
The separate comparison with `pyproject.toml` still checks all root declarations,
including unselected extras.

## Write and replay a private v3 report

From a trusted checkout, use an isolated reviewer Python 3.11+ with
`packaging==26.3` and the absolute path to an independently approved uv 0.12.3.
Reuse the private alert snapshot (`alerts.json`) and the unfiltered
`pip inspect` report (`inspect.json`, format `"1"`) from the installed review.
Its complete PEP 508 marker environment must match the reviewer's exactly.
Do not remove bootstrap tools or other unexpected packages to make the
inventory match.

Set the paths and replace `OWNER/REPOSITORY` with the repository in the alert
snapshot. Run the commands separately from the repository root and check each
exit status. This example selects core. For optional features, add the same
`--extra NAME` once per distinct declared project extra to **both** commands.

```sh
alert_review_dir=/absolute/path/to/private/review
approved_uv=/absolute/path/to/approved/uv
repository=OWNER/REPOSITORY

python -B -I scripts/check_dependency_profile.py --root . \
  --repository "$repository" --alerts "$alert_review_dir/alerts.json" \
  --uv "$approved_uv" --inspect "$alert_review_dir/inspect.json" \
  --check-closure --out "$alert_review_dir/installed-core-v3.json"

python -B -I scripts/check_dependency_profile.py --root . \
  --repository "$repository" --alerts "$alert_review_dir/alerts.json" \
  --uv "$approved_uv" --inspect "$alert_review_dir/inspect.json" \
  --check-closure --verify "$alert_review_dir/installed-core-v3.json"
```

Use a new output file per review. Both commands export the locked profile
offline. Keep the exact bytes of `pyproject.toml`, `uv.lock`, both snapshots and
the report. With the same tools and environment, `--verify` recomputes the report
and compares it byte for byte without rewriting it. A successful replay returns
the original result's exit code, which need not be zero.

Pass `--check-closure` exactly once with `--inspect` for
`lure-installed-profile-v3`. Omitting it keeps installed v2 as the default.
Use `--legacy-inspect-v1` only for installed v1 replay, never with
`--check-closure`. There is no automatic fallback. Without `--inspect`, the
ordinary dependency profile is unchanged and the closure flag is invalid.

## Read the result

V3 retains the embedded profile, `inspect_sha256`, `packages`, package counts,
`project_metadata`, all alert evidence and the warnings in `limitations`.
`project_metadata` covers the root only. The new `closure` check
also examines transitive declarations, without comparing them to source files.
The CLI summary shows only `closure.status` and `closure.counts` for this check.
Read the private report for `closure.issues`, sorted and deduplicated by
canonical `(package, kind)`. Any issue means closure `drift`; otherwise it is
`match`.

| Issue kind | Which package to inspect |
|---|---|
| `missing_root` | The expected project is absent. Nothing is reachable; there is no fallback to the source declarations. |
| `missing_requirement` | The declaring package has an active requirement with no installed target. |
| `version_mismatch` | The installed target falls outside the declaring package's required range. The checker still follows the target. |
| `missing_extra` | The installed provider does not declare a requested extra. That extra is not activated. |
| `python_mismatch` | The distribution's `Requires-Python` excludes `python_full_version`. This check covers every installed distribution. |
| `unreachable` | No active chain from the installed root reaches this distribution. Its requirements do not count as active. |

Read the first applicable **overall** result:

| Exit | Status | Meaning |
|---|---|---|
| 2 | `incomplete` | The profile is incomplete (including an empty alert snapshot) or an alert was not evaluated. |
| 1 | `drift` | Package, source, root metadata or closure checks found drift, even with no affected version. |
| 1 | `affected` | No drift, but a supplied alert matches an installed version. |
| 0 | `matches_profile` | No drift and no installed version matches a supplied alert. |

Always review `alerts` and `alert_counts`, including unexpected packages.
Drift and incomplete results can mask an affected version in the overall status.
Editable installs and non-root direct references still require source review.

## Worked example: an extra on a dependency

Suppose the entire inventory is `demo-app`, `engine` 1.4 and `common` 1.0.
The installed root requires `engine[fast]>=1`. The engine provides `fast` and
declares two requirements: `common` and `codec>=2; extra == "fast"`.
No other requirements apply. The report's `closure` is:

```json
{
  "status": "drift",
  "counts": {"reachable": 3, "active_requirements": 3, "issues": 1},
  "issues": [{"package": "engine", "kind": "missing_requirement"}]
}
```

`reachable` counts distinct installed distributions, including the root.
For each one, the checker evaluates markers independently with `extra=""`
and separately for each requested extra it declares. `active_requirements`
counts each `requires_dist` entry active in **any** of those contexts once.
Here, `common` applies in both engine contexts but counts once. The requirement
for the missing dependency counts too.

Inspect the declaring package's retained metadata privately: the issue does
not print the absent target's name or the raw requirement. Even if v2 matched,
this finding alone makes a complete review exit 1.

An extra belongs to its provider. Children do not inherit it, and neither
`provides_extra` nor the presence of an optional package enables it. A later
path can request a new extra on a previously reached package. The check
continues until no new contexts remain, including through cycles. Identical
list entries count separately, but repeated failures of one kind on one
package count as one issue.

## Unsupported inputs and limits of the evidence

The checker validates declarations even on unreachable packages and inactive
branches. It rejects malformed PEP 508 requirements, invalid version ranges,
direct URL requirements, arbitrary equality (`===`), unavailable marker
contexts such as `dependency_groups` or plural `extras`, malformed lists and
duplicate normalized provider extras. Each marker comparison must pair
one variable with one quoted value; two variables or two literals are
unsupported. A URL in a requirement is different
from an installation's `direct_url` source record.

The existing inventory and root metadata limits still apply. Closure also
limits `requires_dist` to 2,048 entries per distribution and 50,000 overall,
with a budget of 250,000 entries across visited marker contexts. Unsupported
evidence, invalid options, export failures and replay mismatches give a
generic error and exit 2, not a report with an `incomplete` summary.

Keep snapshots and reports private and out of version control. Raw metadata
can contain paths, URLs and descriptions; reports still expose package names,
versions, host details and alert data. The reviewer does not open paths or
URLs from the inventory, import target code, run pip or install packages.

A closure match describes consistency of the supplied declarations for one
environment and selection. It is not a solver or evidence of installed bytes,
origin, inventory completeness, the actual target interpreter or runtime
reachability. Replay cannot authenticate the snapshots. This check covers
neither build dependencies nor fresh advisories. Keep the separate audits;
a match does not authorize alert dismissal or deployment.
