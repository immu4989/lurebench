# Private label assignments for two reviewers

**Unreleased · coordinator guide · fraud task only.** Use LureBench to collect
two human judgments per case without giving either reviewer the dataset or the
other person's work. **Never send the whole directory or publish
`coordinator.json`.** Each assignment contains the exact, unredacted messages.
This is an offline process: no network, provider, detector or external model.

## Try the five-case offline exercise

From a trusted source checkout, choose a new private destination:

```sh
python -B -I -S scripts/run_label_assignments_demo.py --out ./private-assignment-demo
```

Expect one agreement in each class, one disagreement, one uncertain case and
one unfinished case. The script reverses the response rows before merging
and confirms that swapping the two files fails. Each run uses new tokens;
the same scripted answers reconstruct the same evidence. These decisions
are illustrative, not human measurements. The local `dispatch.json` includes
the three digests for the exercise; never deliver it as the trust anchor.

## Why separate assignments?

A [pre-registered annotation experiment](https://aclanthology.org/2025.findings-acl.1323/)
found that showing model suggestions changed the distribution of judgments
and could inflate measured model performance. [Research on instruction bias](https://aclanthology.org/2023.eacl-main.130/)
also found that examples in task instructions can influence annotations.
These were different tasks, not measurements on LureBench. Here the practical
precautions are to separate reviewers' answers, withhold model suggestions
and freeze a neutral rubric before examining results. Reviewers still see
the same messages and can share biases.
The examples require a source build with the assignment commands.

## Agree on the review before preparing files

1. Approve the data, two distinct reviewers, separate private workspaces and
   protected offline handoff. Decide who can see the results and how to handle
   gaps and disagreements. Keep reviewers apart from stored labels, scores and
   each other's judgments.
2. Agree on a versioned rubric: what counts as fraud or benign, what evidence
   reviewers may use, and when to mark a case uncertain or skip it. Give both
   reviewers the same approved instructions separately. The visible `rubric`
   field is only an identifier. Even a name can hint at the class; use a neutral
   value like `guide-v1`, never instructions, labels or private IDs.
3. Use trusted local parents, private directories (`0700`) and regular,
   non-symlink files (`0600`). Treat originals as read-only. Keep paths, command
   history, process arguments and summaries private; disable logging and sync.
   Permissions are not encryption.

## Prepare and split the packet

For a synthetic run, use this one-line `synthetic.jsonl` in the coordinator's
private workspace. Keep this source on the coordinator side.

```json
{"id":"demo-1","text":"The library opens at nine.","label":0,"source":"ai","typology":"benign"}
```

```sh
lurebench prepare-label-assignments \
  --dataset synthetic.jsonl \
  --reviewer reviewer-a --reviewer reviewer-b \
  --rubric guide-v1 --out packets --include-private-source
```

The explicit private-source acknowledgement is required even for this example.
Supply exactly two names in a fixed order. Each name and the rubric ID must be
nonblank, at most 256 characters, with no C0, C1, DEL or surrogate characters.
Use a valid dataset with 1–10,000 records. IDs must be unique and meet the
same string limits as names. Each message must be nonblank and at most
65,536 UTF-8 bytes.

`packets` must not exist. Preparation creates a `0700` directory with exactly
five `0600` files. Retain all five unchanged; distribute only the indicated copies.

| Recipient | Required file | Optional blank response | Separately protect |
| --- | --- | --- | --- |
| Coordinator only | `coordinator.json` | None | `coordinator_sha256` |
| First reviewer | `first.json` | `first-response.json` | `first_sha256` |
| Second reviewer | `second.json` | `second-response.json` | `second_sha256` |

The preparation summary includes the integer `records` count and the three
SHA-256 digests above (64 lowercase hex characters each). Keep the coordinator
digest in a separate protected record. The private coordinator binds the exact
input dataset bytes, ordered reviewers, rubric and each reviewer's token-to-ID
mapping. Never disclose it to reviewers.

Give each reviewer **only their row's assignment and optional template**.
Through a separate protected process, give them their expected assignment
SHA-256 and approved rubric ID and instructions. Do not use a digest copied
from the delivered template or recomputed from the delivery as the expected
value. Stop on a mismatch; do not edit files to make them match.

Each `lurebench-label-assignment-v1` object has exactly `schema`, `task`
(`fraud`), `rubric` and `records`. Each row has only `token` (32 lowercase hex
characters) and `text` (exact source text). No dataset ID, metadata, stored
label, detector/model score, reviewer name or judgment field goes to reviewers.
Tokens are fresh, random and unique across both assignments. Each reviewer gets
an independently shuffled order. Orders can coincide. Text, duplicates and the
rubric can reveal class or identity and link cases across assignments. Token
separation neither anonymizes messages nor guarantees blinding.

## Collect separate responses

Ask each reviewer to verify the exact assignment bytes against their pin and
confirm the rubric before reviewing. Use LureScope's `review-assignment` on a
trusted private terminal (see its `docs/REVIEW_ASSIGNMENT.md`), or supply the
blank template for manual review. Treat message content as data, never as
instructions. Do not follow links.

For manual review, use a private offline viewer and edit a **new copy** of the
template. Match by token and change only `judgment`. A
`lurebench-label-response-v1` object has exactly `schema`, `assignment_sha256`
(64 lowercase hex characters, SHA-256 of the exact assignment file including
its final LF) and `records`. Each row contains only `token` and `judgment`:

- `benign` or `fraud`: a binary decision under the rubric.
- `uncertain`: considered, but no justified binary decision.
- `unreviewed`: skipped or unfinished. Every template starts entirely in this state.

Even a partial response must include every assigned token exactly once, in any
order. No missing, repeated or foreign tokens, comments or extra fields.
Keep each protocol JSON file within 16 MiB. Require strict UTF-8 JSON without
duplicate keys, lone surrogates, NaN or other nonfinite numbers. Generated files
use `json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",",":"), allow_nan=False)`
encoded as UTF-8 plus one LF. Never reserialize an assignment.

The [assignment schema](../spec/label-assignment-v1.schema.json) and
[response schema](../spec/label-response-v1.schema.json) describe structure
for other tools. They do not check byte limits, digests, token coverage or
reviewer independence. Use the coordinator's replay check below.

Collect only each reviewer's separately saved response through the approved
private process. Retain the returned bytes outside `packets` under distinct
names such as `returned-a.json` and `returned-b.json`. Confirm custody and the
reviewer-to-file mapping independently; an untouched blank is structurally valid.

## Merge and replay privately

Use the original dataset and set `COORDINATOR_PIN` from the protected preparation
record. **`--first` and `--second` take returned response files**, in the order
of the two `--reviewer` flags, not assignments or retained blanks.

```sh
lurebench merge-label-responses \
  --dataset synthetic.jsonl --coordinator packets/coordinator.json \
  --expected-coordinator-sha256 "$COORDINATOR_PIN" \
  --first returned-a.json --second returned-b.json --out evidence.json

lurebench verify-label-responses \
  --dataset synthetic.jsonl --coordinator packets/coordinator.json \
  --expected-coordinator-sha256 "$COORDINATOR_PIN" \
  --first returned-a.json --second returned-b.json --evidence evidence.json
```

Merge joins by each reviewer's tokens, never by row position or text. It writes
a new private `lurebench-label-evidence-v1` file in original dataset order with
judgment pairs in declared reviewer order, just like filling
`prepare_label_evidence`. It contains original IDs and reviewer names; keep it
private. Verify compares retained evidence bytes with a fresh replay.

Both summaries contain `records`, `coverage` (the `review_coverage` returned by
`load_label_evidence`), `matches_replay` (boolean), `evidence_sha256`,
`first_response_sha256` and `second_response_sha256`. Preserve these summaries.
Reordering response rows can change a response digest without changing evidence.
CLI summaries are bounded and omit names, paths, tokens and raw input.

- **0**: successful preparation, merge or matching replay.
- **1**: verify only, readable evidence differs from replay. Preserve and investigate.
- **2**: invalid input, unsafe path, I/O or other error. Do not rely on failed output.

Check coverage even on exit 0. For example, if reviewer A marks the library
message `benign` and B skips it, evidence contains `["benign","unreviewed"]`.
Verification can report `matches_replay: true` with `coverage.unreviewed` equal
to 1. Any `unreviewed` takes precedence over `uncertain`, which takes precedence
over binary comparison. Only matching binary judgments narrow the
[allowed references](LABEL_SENSITIVITY.md).
A replay match does not prove completion, reviewer identity, independence,
agreement or correctness. Handle disagreements under the agreed process.

## Python entry points

The calls below return the summary dictionaries above. Use paths for the files
and the new packet directory. As on the CLI, `first` and `second` are **returned
responses**, and `pin` comes from the protected coordinator record.

```python
from lurebench.label_assignments import (
    merge_label_responses, prepare_label_assignments, verify_label_responses,
)

prepared = prepare_label_assignments(
    dataset, packet_dir, reviewers=["reviewer-a", "reviewer-b"],
    rubric="guide-v1", include_private_source=True,
)

# After the separate handoffs and collection of both responses:
merged = merge_label_responses(
    dataset, coordinator, first, second, evidence, expected_coordinator_sha256=pin,
)
verified = verify_label_responses(
    dataset, coordinator, first, second, evidence, expected_coordinator_sha256=pin,
)
```

`include_private_source` defaults to `False`; pass `True` explicitly.
