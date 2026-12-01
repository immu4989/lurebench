"""Optional independent CycloneDX schema reference; no network or project imports."""

import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("cyclonedx.validation.json")
ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location(
    "sbom_reference", ROOT / "scripts/check_sbom_reference.py",
)
reference = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reference)


def fixture():
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "library", "name": "synthetic", "version": "1.0"}}}


def test_reference_accepts_small_valid_document_offline():
    result = reference.validate(json.dumps(fixture()).encode())
    assert result["status"] == "schema_valid"
    assert len(result["sbom_sha256"]) == 64


@pytest.mark.parametrize("change", [
    {"bomFormat": "not-cyclonedx"}, {"version": True}, {"specVersion": "1.7"},
])
def test_reference_rejects_invalid_schema_claims(change):
    value = fixture()
    value.update(change)
    with pytest.raises(ValueError):
        reference.validate(json.dumps(value).encode())


def test_schema_validation_does_not_claim_dependency_coverage():
    # Valid schema with an empty inventory is not evidence of graph completeness.
    result = reference.validate(json.dumps(fixture()).encode())
    assert "schema_validity_is_not_inventory_completeness" in " ".join(result["limitations"])


@pytest.mark.parametrize("raw", [
    b'{"specVersion":"1.5","specVersion":"1.5"}',
    b'{"specVersion":"1.5","version":1e999}', b'{"specVersion":"1.5","version":NaN}',
])
def test_reference_preflight_rejects_ambiguous_or_nonfinite_json(raw):
    with pytest.raises(ValueError):
        reference.validate(raw)
