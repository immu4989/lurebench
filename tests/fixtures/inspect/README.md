# Synthetic Inspect interoperability fixture

Original, defanged LureBench test inputs under this repository's Apache-2.0
license. No real messages, provider responses, model measurements or agency data.
The values 0.8 and 0.2 are arbitrary test probabilities, not model results.

Generated using [inspect-ai 0.3.291](https://pypi.org/project/inspect-ai/0.3.291/)
and its EvalLog model, not by copying an evaluation dataset or transcript.
The generator fixes identifiers/timestamps and makes no model or network calls:

```sh
python scripts/build_inspect_fixture.py --out tests/fixtures/inspect
```

Use a temporary development environment containing the pinned SDK and LureBench.
The generator intentionally replaces these two synthetic files; never point it
at retained evaluation evidence. Reference tests assert exact regeneration and
use Inspect's own log reader. A separate test runs a no-model synthetic Inspect
task and converts its actual log.

Format research also inspected immutable upstream source revision
[`c574b6bf6674e6d5f6cbb0f95059d7427b23d54b`](https://github.com/UKGovernmentBEIS/inspect_ai/blob/c574b6bf6674e6d5f6cbb0f95059d7427b23d54b/src/inspect_ai/log/_log.py).
This is not a claim that the PyPI wheel was built from that commit; compatibility
is tested against the pinned distribution.
