"""Generated cache histories against a small independent persistence model."""

import json
import tempfile
from pathlib import Path

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from lurebench.diskcache import CacheWriteError, JsonDiskCache  # noqa: E402

if hypothesis.__version__ != "6.170.15":
    pytest.fail("property reference requires hypothesis==6.170.15", pytrace=False)

VALUES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1000, max_value=1000),
    st.text(alphabet="abcé東京", max_size=20),
)
OPERATIONS = st.one_of(
    st.tuples(st.just("set"), st.sampled_from(["a", "b", "é"]), VALUES),
    st.tuples(st.sampled_from(["flush", "restart", "invalidate", "repair"])),
)


@settings(max_examples=150, derandomize=True, database=None, deadline=None)
@given(st.lists(OPERATIONS, min_size=1, max_size=50))
def test_generated_histories_preserve_last_valid_disk_snapshot(operations):
    with tempfile.TemporaryDirectory(prefix="lure-cache-property-") as directory:
        path = Path(directory) / "cache.json"
        cache = JsonDiskCache(str(path), flush_every=0)
        cache.flush()
        persisted = path.read_bytes()
        expected = {}
        invalid = False
        for operation in operations:
            name = operation[0]
            if name == "set":
                _, key, value = operation
                cache.set(key, value)
                expected[key] = value
            elif name == "invalidate":
                # Legal Python string, but not a Unicode scalar/UTF-8 observation.
                cache.set("bad", "\ud800")
                expected["bad"] = "\ud800"
                invalid = True
            elif name == "repair":
                cache.set("bad", "corrected")
                expected["bad"] = "corrected"
                invalid = False
            elif name == "flush":
                if invalid:
                    with pytest.raises(CacheWriteError):
                        cache.flush()
                    assert path.read_bytes() == persisted
                else:
                    cache.flush()
                    persisted = path.read_bytes()
                    assert json.loads(persisted) == expected
            else:
                cache = JsonDiskCache(str(path), flush_every=0)
                expected = json.loads(persisted)
                invalid = False
            assert cache.snapshot() == expected
            assert JsonDiskCache(str(path), read_only=True).snapshot() == json.loads(persisted)
            assert not list(Path(directory).glob(".lurecache-*.tmp"))
