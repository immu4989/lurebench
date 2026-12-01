"""Validate a trusted local CycloneDX 1.5 export with the pinned reference schema.

This checks format, not graph coverage, authenticity or government requirements.
No project imports or remote schema fetching are permitted.
"""

import argparse
import hashlib
import importlib.metadata
import json
import math
import socket
from pathlib import Path
from unittest.mock import patch


def validate(raw):
    if not 0 < len(raw) <= 16 * 1024 * 1024:
        raise ValueError("SBOM exceeds reference validation input limit")
    if (importlib.metadata.version("cyclonedx-python-lib") != "11.12.0"
            or importlib.metadata.version("jsonschema") != "4.26.0"):
        raise ValueError("use pinned CycloneDX 11.12.0 and jsonschema 4.26.0")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def finite(value):
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("nonfinite JSON number")
        return result

    def reject(_value):
        raise ValueError("nonstandard JSON constant")

    text = raw.decode("utf-8")
    document = json.loads(text, object_pairs_hook=unique,
                          parse_float=finite, parse_constant=reject)
    # The reference schema does not constrain the specVersion string to 1.5.
    # Bind our advertised profile explicitly before invoking that validator.
    if not isinstance(document, dict) or document.get("specVersion") != "1.5":
        raise ValueError("expected the CycloneDX 1.5 profile")

    def forbidden(*args, **kwargs):
        raise RuntimeError("remote schema access is forbidden")

    with (patch.object(socket, "socket", forbidden),
          patch.object(socket, "create_connection", forbidden),
          patch.object(socket, "getaddrinfo", forbidden)):
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator

        error = JsonStrictValidator(SchemaVersion.V1_5).validate_str(text)
    if error is not None:
        raise ValueError("export does not satisfy the reference CycloneDX 1.5 schema")
    return {
        "format": "lure-cyclonedx-schema-check-v1", "status": "schema_valid",
        "schema_version": "1.5", "validator": "cyclonedx-python-lib==11.12.0",
        "jsonschema": "4.26.0", "sbom_sha256": hashlib.sha256(raw).hexdigest(),
        "limitations": [
            "schema_validity_is_not_inventory_completeness_or_semantic_reconciliation",
            "no_authentication_or_government_minimum_elements_compliance_claim",
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path)
    args = parser.parse_args(argv)
    try:
        if (args.sbom.is_symlink() or not args.sbom.is_file()
                or args.sbom.stat().st_size > 16 * 1024 * 1024):
            raise ValueError("expected a bounded regular local file")
        with args.sbom.open("rb") as stream:
            raw = stream.read(16 * 1024 * 1024 + 1)
        result = validate(raw)
    except (OSError, ValueError, RuntimeError, ImportError, RecursionError) as exc:
        result = {"format": "lure-cyclonedx-schema-check-v1", "status": "incomplete",
                  "error_type": type(exc).__name__}
        print(json.dumps(result, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
