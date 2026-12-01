# Label-withheld evaluator handoff

Unreleased offline workflow. Separate **the inputs an approved evaluator needs**
from labels, private metadata, original identifiers and original record order.
Rejoin complete returned probabilities into the existing
[external-prediction replay](EXTERNAL_PREDICTIONS.md) workflow without rerunning a
model. It works for fraud and provenance tasks; the positive class is explicitly
`fraud_lure` or `ai_authored`, respectively.

**This exports unredacted message text. It is not anonymization, de-identification,
a secure enclave, or proof of a blind evaluation.** Text may contain private data,
its own labels, recognizable public examples, links or malicious instructions.
Only use approved, licensed data with an approved recipient and transport. This
tool does not upload anything. Treat message bodies as data, not instructions to
execute, and do not open their links or attachments as part of this workflow.

## Who this helps

An agency assessment team or company can retain its truth labels while asking an
approved supplier to return scores. A researcher can compare an outside detector
without exposing internal lineage/source annotations. A community maintainer can
reproduce a synthetic protocol before seeking consented external evaluations.
These are intended uses, not evidence of deployment, benefit or government approval.

## Prepare and verify the retained handoff

```sh
lurebench prepare-handoff --dataset approved-private.jsonl --task fraud \
  --detector-name reviewed-gateway --context reviewed-config-v1 --out handoff
lurebench verify-handoff --dataset approved-private.jsonl --bundle handoff
```

`handoff` must not exist. The output layout deliberately separates the two roles:

```text
handoff/
  private/plan.json                 KEEP PRIVATE: mapping secret and source binding
  share/request.json               Approved evaluator input: opaque IDs and exact text
  share/response-template.json     Pending response form; no text or labels
```

Retain the original dataset and `private/plan.json` with access restricted to the
assessment team. **Never send the whole `handoff` directory.** Share only the two
files in `share/`, through separately approved means. They still contain sensitive
message text and operator-supplied model/context descriptions; keep secrets and
private study names out of those descriptions. No source filename, dataset hash,
original ID, source/provenance annotation, typology, label or metadata field is
included by the exporter in shared records.

A fresh 32-byte random secret determines HMAC-SHA256 IDs over original ID and
message digest. Sorting by these opaque IDs avoids carrying source order into the
handoff. Exact duplicate text is not hidden or deduplicated. The recipient sees
every message, the sample size and duplicate content; these can still leak study
information. The source fields are omitted, not a claim that their meaning cannot
be inferred. Pseudonyms differ across fresh exports, but message content itself
may make linking trivial. The private plan is not encrypted.

## Return scores and rejoin privately

The evaluator copies the response template into a **separate response file**, keeps
its task, positive class, detector declaration, request digest, IDs and text digests
unchanged, and fills every record with either:

- `"status": "scored", "score": 0.73` — a finite positive-class probability in [0, 1];
- `"status": "abstained", "score": null` — an explicit abstention.

Array order may change; IDs are used to join. Do not overwrite the retained pending
template. The recipient must not silently convert a model error, refusal without a
declared abstention policy, missing record, raw logit or correctness score into a
probability. `pending` and `error` cannot be imported as an abstention. For experiments
that must preserve errors or multiple trials, use [repeated-trial accounting](REPEATED_TRIALS.md)
under its own explicit protocol; this handoff currently supports one complete
outcome per record only.

Back in the assessment team's private environment:

```sh
lurebench convert-handoff --dataset approved-private.jsonl --bundle handoff \
  --response returned-response.json --out mapped-predictions.json
lurebench verify-handoff-predictions --dataset approved-private.jsonl --bundle handoff \
  --response returned-response.json --predictions mapped-predictions.json
lurebench import-predictions --dataset approved-private.jsonl \
  --predictions mapped-predictions.json --out replay-import
```

The converted file contains **original record IDs** and is private; do not send it
back to the evaluator. Conversion reconstructs both shared files from the retained
private plan and exact dataset bytes, admits the response strictly, and reuses
existing complete prediction validation. Conflicting outcomes for identical text
are rejected because a text-keyed replay cannot represent both; they are never
averaged, selected, or quietly collapsed.

The replay context binds the raw private plan, request, response and source
digests. Different response bytes yield different contexts even when scores are
unchanged. Retain the CLI's conversion summary with its source hashes in your
protected assessment record. Hashes do not authenticate the author or prove the
declared detector actually ran. If an attacker can replace the whole private plan,
dataset and shared files, this tool has no separate trusted anchor to detect it.

## Limits and failure semantics

Input datasets are at most 64 MiB and 10,000 unique-ID nonblank records. Shared JSON,
responses and converted predictions are each at most 16 MiB; private plans are at
most 8 KiB. Strict UTF-8 JSON rejects duplicate keys, nonfinite numbers and invalid
Unicode; each file must be a bounded regular non-symlink file. The private plan
must not be group/world-readable on POSIX. Parent directories must be trusted;
there is no filesystem snapshot or adversarial-ancestor guarantee.

All documents are validated before output creation. New directories are 0700 and
files 0600 where those POSIX modes apply. Existing paths, including dangling links,
are not overwritten. An I/O interruption can leave a partial **new** directory;
the private plan is written last and verification rejects incomplete layouts. Do
not use that directory as a completed handoff or automatically overwrite it.
Verification reads and compares; it never repairs, regenerates a secret or mutates
retained evidence. Independent files are not an atomic transaction.

CLI exit codes: **0** successful preparation/conversion or matching replay;
**1** changed shared/converted bytes with otherwise valid reconstruction;
**2** invalid inputs/configuration/filesystem failure. Error messages do not echo
source IDs, text, secrets or filesystem paths. A replay match is not model quality.

Three JSON schemas describe [request](../spec/label-withheld-request-v1.schema.json),
[response](../spec/label-withheld-response-v1.schema.json) and
[private plan](../spec/label-withheld-private-plan-v1.schema.json) shapes. Schemas
alone do not prove unique IDs, exact coverage, task-polarity agreement, byte limits,
input bindings, or successful execution; use the runtime verifier too. The response
schema also permits pending templates, which conversion deliberately rejects.

## Safe synthetic demonstration

```sh
python scripts/run_handoff_demo.py --out synthetic-handoff-demo
```

This creates two synthetic messages, fixed artificial 0.5 scores, a verified
handoff/conversion and a replay import. It makes no network/model call and reports
no accuracy claim. It is a workflow example, not a measurement of any detector.

## Research basis and remaining study controls

[NIST AITE](https://www.nist.gov/news-events/news/2026/07/announcing-nists-artificial-intelligence-technology-evaluation-aite)
uses blind data and a sequestered environment to reduce contamination. This much
narrower workflow only withholds explicit fields and source order during a manual
handoff. It is not an AITE implementation; AITE's initial tasks are not email fraud.
[Inspect's log guidance](https://inspect.aisi.org.uk/eval-logs.html) motivates stable
sample identity when ordering changes. Neither organization endorses this project.

Use independently approved sampling, label review, lineage-aware split auditing,
predeclared thresholds/comparisons, protected preregistration, approved execution
and external review. The tool does not prevent a recipient from recognizing public
data, retraining on messages, accessing labels elsewhere, selecting a favorable
response, or misreporting model/configuration. It does not evaluate calibration,
distribution shift, reviewer quality, mission impact or procurement suitability.
