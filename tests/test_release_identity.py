"""Release identity checks must reject contradictions without importing packages."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location("release_check", ROOT / "scripts/verify_release.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


@pytest.fixture
def source(tmp_path):
    (tmp_path / "lurebench").mkdir()
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "lurebench"\nversion = "1.2.3"\n',
        encoding="utf-8",
    )
    (tmp_path / "lurebench/__init__.py").write_text('__version__ = "1.2.3"\n', encoding="utf-8")
    (tmp_path / "CITATION.cff").write_text("cff-version: 1.2.0\nversion: 1.2.3\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "![Version](https://img.shields.io/badge/version-1.2.3-abcdef)\n",
        encoding="utf-8",
    )
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## 1.2.3 — 2026-01-01\n", encoding="utf-8"
    )
    return tmp_path


def test_consistent_identity_is_accepted_without_import(source):
    with (source / "lurebench/__init__.py").open("a") as stream:
        stream.write('raise RuntimeError("do not import source")\n')
    assert check.verify("v1.2.3", source) == "1.2.3"


@pytest.mark.parametrize(
    "file,suffix",
    [
        ("lurebench/__init__.py", '__version__ = "9.9.9"\n'),
        ("lurebench/__init__.py", '__version__ += ".changed"\n'),
        ("lurebench/__init__.py", "del __version__\n"),
        ("CITATION.cff", "version: 9.9.9\n"),
        ("CITATION.cff", "version: 1.2.3\n"),
        ("pyproject.toml", 'version = "9.9.9"\n'),
        ("pyproject.toml", 'dynamic = ["version"]\n'),
        ("README.md", "![Version](https://img.shields.io/badge/version-9.9.9-abcdef)\n"),
        ("CHANGELOG.md", "\n## 1.2.3 — conflicting second release\n"),
    ],
)
def test_contradictory_or_duplicate_versions_fail(source, file, suffix):
    with (source / file).open("a") as stream:
        stream.write(suffix)
    with pytest.raises(ValueError):
        check.verify("v1.2.3", source)


@pytest.mark.parametrize(
    "raw",
    [
        "[project]\nname = 'lurebench'\nversion = '1.2.3'\n",
        '[project] # comment\nname = "lurebench"\nversion = "1.2.3" # comment\n',
        "project = {name = 'lurebench', version = '1.2.3'}\n",
    ],
)
def test_real_toml_syntax_is_supported(source, raw):
    (source / "pyproject.toml").write_text(raw, encoding="utf-8")
    assert check.verify("v1.2.3", source) == "1.2.3"


@pytest.mark.parametrize("tag", ["1.2.3", "v01.2.3", "v١.2.3", "v1.2.3rc1", "v1.2.4", "v1.2.3\n"])
def test_tag_is_canonical_ascii_stable_version(source, tag):
    with pytest.raises(ValueError):
        check.verify(tag, source)


@pytest.mark.parametrize(
    "raw",
    [
        "version: '1.2.3\"\n",
        "version: \n1.2.3\n",
        "version: &anchor 1.2.3\n",
        "version: 1.2.3\n---\nversion: 9.9.9\n",
    ],
)
def test_citation_version_is_one_unambiguous_scalar(source, raw):
    (source / "CITATION.cff").write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        check.verify("v1.2.3", source)


@pytest.mark.parametrize("raw", ["version: 1.2.3\n", "version: '1.2.3'\n", 'version: "1.2.3"\n'])
def test_citation_plain_or_matching_quotes(source, raw):
    (source / "CITATION.cff").write_text(raw, encoding="utf-8")
    assert check.verify("v1.2.3", source) == "1.2.3"


def test_readme_arbitrary_version_substring_does_not_count_as_badge(source):
    (source / "README.md").write_text("old note version-1.2.3- not a badge\n", encoding="utf-8")
    with pytest.raises(ValueError):
        check.verify("v1.2.3", source)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "[tool.demo]\nvalue = 1\n",
        "[project]\nname = 'other'\nversion = '1.2.3'\n",
        "[project]\nname = '../outside'\nversion = '1.2.3'\n",
        "[project]\nname = 'lurebench'\nversion = 123\n",
    ],
)
def test_missing_malformed_or_unsupported_identity_is_rejected(source, raw):
    (source / "pyproject.toml").write_text(raw, encoding="utf-8")
    with pytest.raises(ValueError):
        check.verify("v1.2.3", source)


def test_cli_failure_has_no_success_or_traceback(source, capsys):
    (source / "CITATION.cff").write_text("private invalid data", encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        check.main(["v1.2.3", "--root", str(source)])
    assert raised.value.code == 1
    out = capsys.readouterr()
    assert not out.out and "Traceback" not in out.err and "private invalid data" not in out.err


def test_checkout_metadata_consistency():
    assert check.verify("v0.11.0", ROOT) == "0.11.0"


@pytest.mark.parametrize(
    "suffix",
    [
        "from synthetic import __version__\n",
        "import synthetic as __version__\n",
        "def __version__():\n    return '9.9.9'\n",
        "class __version__:\n    pass\n",
        "match '9.9.9':\n    case __version__:\n        pass\n",
    ],
)
def test_nonassignment_bindings_cannot_replace_version(source, suffix):
    with (source / "lurebench/__init__.py").open("a") as stream:
        stream.write(suffix)
    with pytest.raises(ValueError):
        check.verify("v1.2.3", source)


def test_annotated_literal_version_is_supported(source):
    (source / "lurebench/__init__.py").write_text('__version__: str = "1.2.3"\n')
    assert check.verify("v1.2.3", source) == "1.2.3"


def test_release_inputs_have_explicit_byte_limit(source, monkeypatch):
    monkeypatch.setattr(check, "MAX_INPUT_BYTES", 8)
    with pytest.raises(ValueError, match="byte limit"):
        check.verify("v1.2.3", source)


def test_missing_input_is_controlled_error(source):
    (source / "CITATION.cff").unlink()
    with pytest.raises(ValueError, match="missing"):
        check.verify("v1.2.3", source)


def test_dynamic_expression_is_not_executed(source):
    (source / "lurebench/__init__.py").write_text("__version__ = str(123)\n")
    with pytest.raises(ValueError, match="literal string"):
        check.verify("v1.2.3", source)
