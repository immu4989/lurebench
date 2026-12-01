import itertools
import json
import os
import random
import re

import pytest

from lurebench.audit import audit_splits, family_id, jaccard, load_audit_inputs, shingles
from lurebench.cli import _parse_splits, main
from lurebench.corpus_v2 import cluster_records
from lurebench.schema import Lure


@pytest.mark.parametrize("limit,value", [
    ("MAX_AUDIT_RECORDS", 1), ("MAX_AUDIT_TEXT_CHARS", 1),
    ("MAX_AUDIT_SHINGLES", 1), ("MAX_AUDIT_SHINGLE_CHARS", 1),
    ("MAX_AUDIT_POSTINGS", 0), ("MAX_AUDIT_COMPARISONS", 0),
    ("MAX_AUDIT_SET_ITEMS", 1), ("MAX_AUDIT_FINDINGS", 0),
])
def test_audit_exhaustion_is_not_a_partial_pass(monkeypatch, limit, value):
    import lurebench.audit as module

    monkeypatch.setattr(module, limit, value, raising=False)
    splits = {"train": [_lure("a", "shared words")], "test": [_lure("b", "shared words")]}
    with pytest.raises(ValueError, match="limit"):
        audit_splits(splits, shingle_size=1)


def test_audit_comparison_limit_is_checked_before_next_similarity(monkeypatch):
    import lurebench.audit as module

    monkeypatch.setattr(module, "MAX_AUDIT_COMPARISONS", 1, raising=False)
    original = module.jaccard
    calls = []

    def counted(left, right):
        calls.append(1)
        return original(left, right)

    monkeypatch.setattr(module, "jaccard", counted)
    with pytest.raises(ValueError, match="limit"):
        audit_splits({"train": [_lure("a", "same")],
                      "test": [_lure("b", "same"), _lure("c", "same")]})
    assert len(calls) <= 1


def test_audit_cli_refuses_existing_output(tmp_path, capsys):
    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_lure("a", "synthetic").to_dict()) + "\n")
    target = tmp_path / "report.json"
    target.write_bytes(b"previous evidence")
    assert main(["audit-splits", "--split", f"train={source}",
                 "--split", f"test={source}", "--out", str(target)]) != 0
    assert target.read_bytes() == b"previous evidence"


def test_audit_cli_publishes_private_report(tmp_path, capsys):
    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_lure("a", "synthetic").to_dict()) + "\n")
    target = tmp_path / "report.json"
    assert main(["audit-splits", "--split", f"train={source}",
                 "--split", f"test={source}", "--out", str(target)]) == 0
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o600


def test_audit_cli_resource_failure_does_not_create_report(tmp_path, monkeypatch, capsys):
    import lurebench.audit as module

    monkeypatch.setattr(module, "MAX_AUDIT_COMPARISONS", 0, raising=False)
    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_lure("a", "synthetic").to_dict()) + "\n")
    target = tmp_path / "report.json"
    assert main(["audit-splits", "--split", f"train={source}",
                 "--split", f"test={source}", "--out", str(target)]) != 0
    assert not target.exists()
    assert not capsys.readouterr().out


@pytest.mark.parametrize("limit,value", [
    ("MAX_AUDIT_RECORDS", 1), ("MAX_AUDIT_TEXT_CHARS", 1),
    ("MAX_AUDIT_SHINGLES", 1), ("MAX_AUDIT_SHINGLE_CHARS", 1),
    ("MAX_AUDIT_POSTINGS", 0), ("MAX_AUDIT_COMPARISONS", 0),
    ("MAX_AUDIT_SET_ITEMS", 1),
])
def test_core_v2_clustering_shares_bounded_work(monkeypatch, limit, value):
    import lurebench.audit as module

    monkeypatch.setattr(module, limit, value)
    with pytest.raises(ValueError, match="limit"):
        cluster_records([_lure("a", "shared words"), _lure("b", "shared words")], shingle_size=1)


@pytest.mark.parametrize("threshold", [0, 0.8])
def test_work_exact_boundary_passes_and_next_pair_stops(monkeypatch, threshold):
    import lurebench.audit as module

    monkeypatch.setattr(module, "MAX_AUDIT_COMPARISONS", 1)
    pair = {"train": [_lure("a", "same")], "test": [_lure("b", "same")]}
    assert len(audit_splits(pair, threshold).near_duplicates) == 1
    pair["test"].append(_lure("c", "same"))
    with pytest.raises(ValueError, match="limit"):
        audit_splits(pair, threshold)


def test_shared_lineage_findings_count_once_per_boundary(monkeypatch):
    import lurebench.audit as module

    monkeypatch.setattr(module, "MAX_AUDIT_FINDINGS", 1)
    result = audit_splits({"train": [_lure("a", "first", family_id="family"),
                                    _lure("b", "second", family_id="family")],
                           "test": [_lure("c", "third", family_id="family")]})
    assert result.family_overlaps == [("family", "train", "test")]
    assert not result.near_duplicates


def test_candidate_posting_budget_counts_repeated_shared_terms(monkeypatch):
    import lurebench.audit as module

    monkeypatch.setattr(module, "MAX_AUDIT_POSTINGS", 1)
    # Only one unique candidate, but two index postings were visited.
    with pytest.raises(ValueError, match="inverted-index work"):
        audit_splits({"train": [_lure("a", "shared words")],
                      "test": [_lure("b", "shared words")]}, shingle_size=1)


@pytest.mark.parametrize("limit", ["MAX_AUDIT_SPLITS", "MAX_AUDIT_FILE_BYTES", "MAX_AUDIT_INPUT_BYTES"])
def test_cli_limits_are_checked_before_dataset_parsing(tmp_path, monkeypatch, limit):
    import lurebench.audit as module

    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_lure("a", "synthetic").to_dict()) + "\n")
    monkeypatch.setattr(module, limit, 1)

    def forbidden(*args, **kwargs):
        raise AssertionError("input must fail before parsing")

    monkeypatch.setattr(module, "iter_jsonl", forbidden)
    with pytest.raises(ValueError, match="limit"):
        load_audit_inputs({"train": str(source), "test": str(source)})


def test_cli_rejects_an_oversized_record_without_output(tmp_path, monkeypatch, capsys):
    import lurebench.audit as module

    source = tmp_path / "source.jsonl"
    source.write_text(json.dumps(_lure("a", "synthetic").to_dict()) + "\n")
    monkeypatch.setattr(module, "MAX_AUDIT_RECORD_BYTES", 16)
    assert main(["audit-splits", "--split", f"train={source}", "--split", f"test={source}"]) == 1
    assert not capsys.readouterr().out


def test_cli_missing_source_is_a_controlled_error(tmp_path, capsys):
    missing = tmp_path / "private-source.jsonl"
    assert main(["audit-splits", "--split", f"train={missing}",
                 "--split", f"test={missing}"]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "private-source" not in output.err


def test_streaming_shingles_match_independent_list_reference():
    rng = random.Random(4989)
    alphabet = ["Alpha", "beta", "café", "東京", "can't", "", "Straße", "🚀"]
    for size in range(1, 21):
        for _ in range(20):
            text = " . ".join(rng.choices(alphabet, k=rng.randrange(40)))
            words = re.findall(r"[\w']+", text.casefold(), re.UNICODE)
            expected = ({" ".join(words)} if words else set()) if len(words) < size else {
                " ".join(words[i:i + size]) for i in range(len(words) - size + 1)
            }
            assert shingles(text, size) == expected


def test_jaccard_matches_union_reference():
    values = [set(), {"a"}, {"b"}, {"a", "b"}, {"a", "c", "d"}]
    for left, right in itertools.product(values, repeat=2):
        expected = len(left & right) / len(left | right) if left | right else 1.0
        assert jaccard(left, right) == expected


def _lure(record_id, text, **meta):
    return Lure(
        id=record_id, text=text, label=1, source="human", typology="phishing", meta=meta
    )


def test_audit_finds_cross_split_near_duplicate():
    train = [_lure("train-1", "please verify your account now using the secure portal link")]
    test = [_lure("test-1", "please verify your account now using the secure portal today")]
    result = audit_splits({"train": train, "test": test}, threshold=0.4, shingle_size=3)
    assert not result.passed
    assert result.near_duplicates[0].left_id == "train-1"


def test_audit_finds_explicit_family_overlap_without_similar_text():
    train = [_lure("a", "alpha beta gamma", family_id="scenario-7")]
    test = [_lure("b", "completely unrelated words", family_id="scenario-7")]
    result = audit_splits({"train": train, "test": test})
    assert result.family_overlaps == [("scenario-7", "train", "test")]


def test_audit_clean_splits_pass_and_fallback_family_is_record_id():
    train = [_lure("a", "alpha beta gamma delta epsilon")]
    test = [_lure("b", "one two three four five")]
    result = audit_splits({"train": train, "test": test})
    assert result.passed
    assert family_id(train[0]) == "a"


@pytest.mark.parametrize("threshold", [0, .25, .5, .8, 1])
@pytest.mark.parametrize("size", [1, 2, 5])
def test_indexed_audit_matches_exhaustive_reference(threshold, size):
    texts = ["", "!!!", "Alpha", "alpha", "beta", "alpha beta", "beta alpha",
             "alpha beta gamma", "ALPHA BETA delta", "café 東京"]
    left = [_lure(f"left-{i}", text) for i, text in enumerate(texts)]
    right = [_lure(f"right-{i}", text) for i, text in enumerate(reversed(texts))]
    expected = {
        (a.id, b.id, round(jaccard(shingles(a.text, size), shingles(b.text, size)), 6))
        for a, b in itertools.product(left, right)
        if jaccard(shingles(a.text, size), shingles(b.text, size)) >= threshold
    }
    audit = audit_splits({"train": left, "test": right}, threshold, size)
    observed = {(p.left_id, p.right_id, p.similarity) for p in audit.near_duplicates}
    assert observed == expected
    assert len(audit.near_duplicates) == len(expected)


def test_family_in_three_splits_reports_all_three_boundaries():
    splits = {name: [_lure(name, name, family_id="shared")]
              for name in ["train", "validation", "test"]}
    assert set(audit_splits(splits).family_overlaps) == {
        ("shared", "train", "validation"), ("shared", "train", "test"),
        ("shared", "validation", "test"),
    }


def test_empty_shingles_are_conservatively_clustered():
    records = [_lure("a", "!!!"), _lure("b", "???"), _lure("c", "ordinary words")]
    clusters, _ = cluster_records(records)
    assert sorted(sorted(r.id for r in c.records) for c in clusters) == [["a", "b"], ["c"]]


@pytest.mark.parametrize("bad", [True, False, 0, -1, 21, 1.0, "5", None])
def test_invalid_shingle_controls_fail_even_for_empty_splits(bad):
    with pytest.raises(ValueError):
        audit_splits({"train": [], "test": []}, shingle_size=bad)
    with pytest.raises(ValueError):
        cluster_records([_lure("a", "one")], shingle_size=bad)


@pytest.mark.parametrize("bad", [True, False, float("nan"), float("inf"), -.1, 1.1, "0.8", None])
def test_invalid_threshold_controls_fail(bad):
    with pytest.raises(ValueError):
        audit_splits({"train": [], "test": []}, threshold=bad)
    with pytest.raises(ValueError):
        cluster_records([_lure("a", "one")], threshold=bad)


@pytest.mark.parametrize("pairs", [["train=a", "train=b"], ["=a"], ["train="], ["missing"]])
def test_split_options_cannot_silently_replace_inputs(pairs):
    with pytest.raises(ValueError):
        _parse_splits(pairs)


def test_cli_single_split_cannot_claim_a_clean_boundary_audit(tmp_path, capsys):
    path = tmp_path / "empty.jsonl"
    path.write_text("")
    assert main(["audit-splits", "--split", f"train={path}"]) == 1
    captured = capsys.readouterr()
    assert "at least two" in captured.err
    assert not captured.out
