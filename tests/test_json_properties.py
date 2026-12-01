"""Finite generated parser properties; enable with hypothesis==6.170.15.

Synthetic inputs only. These are not exhaustive fuzzing or a parser sandbox.
"""

import json

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from lurebench.json_limits import check_json_structure  # noqa: E402
from lurebench.receipts import loads_strict_json as loads  # noqa: E402

if hypothesis.__version__ != "6.170.15":
    pytest.fail("property reference requires hypothesis==6.170.15", pytrace=False)

PROPERTIES = settings(max_examples=400, derandomize=True, database=None, deadline=None)
TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=40)
SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**80), max_value=2**80),
    st.floats(allow_nan=False, allow_infinity=False, min_value=-1e200, max_value=1e200),
    TEXT,
)
VALUES = st.recursive(
    SCALARS,
    lambda child: st.one_of(st.lists(child, max_size=8), st.dictionaries(TEXT, child, max_size=8)),
    max_leaves=40,
)


def _nodes(value):
    if isinstance(value, dict):
        return 1 + len(value) + sum(_nodes(child) for child in value.values())
    if isinstance(value, list):
        return 1 + sum(_nodes(child) for child in value)
    return 1


@PROPERTIES
@given(VALUES, st.booleans(), st.sampled_from([None, 0, 2]))
def test_generated_valid_values_roundtrip_without_normalization(value, ensure_ascii, indent):
    raw = json.dumps(value, ensure_ascii=ensure_ascii, indent=indent, allow_nan=False).encode(
        "utf-8"
    )
    parsed = loads(raw)
    # Serialized type/negative-zero structure matters, not just True == 1.
    assert json.dumps(parsed, sort_keys=True, ensure_ascii=False) == json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
    )


@PROPERTIES
@given(TEXT, SCALARS, SCALARS)
def test_generated_duplicate_keys_reject_and_do_not_echo_private_fields(suffix, left, right):
    key = "private-generated-field-" + suffix
    raw = (
        "{"
        + json.dumps(key, ensure_ascii=True)
        + ":"
        + json.dumps(left)
        + ","
        + json.dumps(key, ensure_ascii=False)
        + ":"
        + json.dumps(right)
        + "}"
    ).encode("utf-8")
    with pytest.raises(ValueError) as error:
        loads(raw)
    assert "private-generated-field-" not in str(error.value)


@PROPERTIES
@given(st.integers(min_value=0xD800, max_value=0xDFFF), st.booleans())
def test_generated_lone_surrogates_reject_in_keys_and_values(codepoint, as_key):
    text = chr(codepoint)
    value = {"nested": [{text: 0} if as_key else {"value": text}]}
    with pytest.raises(ValueError):
        loads(json.dumps(value).encode("utf-8"))


@PROPERTIES
@given(st.binary(max_size=300))
def test_small_arbitrary_bytes_never_escape_validation_or_break_roundtrip(raw):
    try:
        parsed = loads(raw)
    except ValueError:
        return
    encoded = json.dumps(parsed, ensure_ascii=False, allow_nan=False).encode("utf-8")
    assert json.dumps(loads(encoded), sort_keys=True) == json.dumps(parsed, sort_keys=True)


@PROPERTIES
@given(VALUES)
def test_generated_structure_budget_matches_independent_tree_node_count(value):
    text = json.dumps(value, ensure_ascii=True, allow_nan=False)
    count = _nodes(value)
    check_json_structure(text, max_nodes=count)
    if count > 1:
        with pytest.raises(ValueError, match="node"):
            check_json_structure(text, max_nodes=count - 1)
