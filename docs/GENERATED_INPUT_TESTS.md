# Generated-input regression checks (unreleased)

[NIST's developer-verification guidance](https://www.nist.gov/publications/guidelines-minimum-standards-developer-verification-software)
recommends automated tests, historical regressions and fuzzing among a broader
set of techniques. This project uses finite property-based tests as **one
additional check**, not as proof of conformance to that guidance.

## What is exercised

Both repositories generate small synthetic JSON trees, valid Unicode, duplicate
keys with different escape encodings, lone surrogates and arbitrary bounded bytes.
Assertions cover exact representation round-trips, redacted errors and the
structural budget against an independent tree-node counter. The standard-library
decoder is still part of both production and reference serialization; this is
not an independent complete JSON parser implementation.

LureBench also generates sequences of cache writes, invalid staged values,
flushes, repairs and restarts. A simple model tracks the last valid disk snapshot:
a failed flush must not replace it or silently lose staged observations. No
provider callback or real stored evaluation is used.

LureScope generates malformed header values, HTML tag/attribute sequences and
small arbitrary byte messages. Scoring constructors and network entry points
are replaced by failures during each case. Inputs must produce a serializable
parsed result or an explicit bounded/malformed-input rejection, never a partial
risk decision.

## Reproduce

These are optional test-tool dependencies, **not runtime dependencies and not
included in the project's lockfile advisory inventory**. The CI reference step
pins Hypothesis 6.170.15 and sortedcontainers 2.4.0:

```text
uv run --frozen --with hypothesis==6.170.15 --with sortedcontainers==2.4.0 pytest -q tests/test_json_properties.py tests/test_cache_properties.py
```

Ordinary pytest skips the optional modules when Hypothesis is absent. The
reference files reject a different Hypothesis version rather than silently
claiming the same experiment. Tests use `derandomize=True`, no example database,
and no timing deadline; the workflow has its own wall-time limit. JSON properties
use at most 400 examples per property, email properties at most 600, and cache
histories at most 150 sequences of at most 50 operations. These are generation
budgets, **not counts of independent vulnerabilities or proofs of all inputs**.

[Hypothesis documents](https://hypothesis.readthedocs.io/en/latest/tutorial/replaying-failures.html)
how failures are shrunk and replayed. Reproducibility also depends on Python,
Hypothesis and test code: retain the version, minimized synthetic example and
revision. Promote discovered failures to fixed ordinary pytest regressions; do
not rely solely on a saved opaque replay blob.

## Findings and scope

The new Scope checks exposed a valueless `href` crash and low-level CPython
address-header failures. Follow-up fixed regressions also cover a missing `alt`
turning into invented text, last-duplicate-attribute selection and unfinished
text left in the parser buffer.

The extractor now treats empty attribute values as empty strings and keeps the
first attribute, matching the narrow duplicate-attribute rule in the
[HTML standard](https://html.spec.whatwg.org/multipage/parsing.html#parse-error-duplicate-attribute).
Repeated attributes create an `ambiguous_html_attributes` review cue, retained
in minimized proofs. `HTMLParser.close()` processes buffered end-of-input text.
As documented by [Python](https://docs.python.org/3/library/html.parser.html),
this parser is tolerant and does not implement browser tree construction. None
of these changes establishes complete visual/content equivalence to an email client.

Observed `IndexError` / `AttributeError` failures within standard-library header
interpretation become a redacted `EmailMalformed` validation error. Oversized
and overly complex mail retain their separate rejection types. API input errors
produce no score or proof; a future interpreter may recover some malformed
syntax with a visible defect instead. General provider and application failures
are not silently reclassified as valid email.

The earlier portable-wheel probes also found unpaired-surrogate admission in
Bench; its ordinary regressions now preserve strict UTF-8 round-trips and redact
duplicate field names. Generated JSON/cache tests supplement those fixes.

No real mail, external targets, credential use, paid models, coverage-guided
campaign, penetration test, OS sandbox or certification is involved. Larger
inputs, MIME/client rendering differences, concurrency, dependencies and new
interpreter versions still need separate testing.
