"""A declared-lineage holdout must not silently train on the same message."""

from copy import deepcopy

import pytest
from test_crossgen_lineage import Recorder, corpus

from lurebench.crossgen import cross_generator_provenance, render_markdown


def _folds():
    Recorder.trained = []
    data = corpus()
    cross_generator_provenance(data, detector_cls=Recorder)
    folds = list(Recorder.trained)
    # Instrumented callbacks now receive detached records. Alter the caller's
    # intended input, not those callback copies, to test admission on the rerun.
    original = {record.id: record for record in data}
    for fold in folds:
        fold.train_records = [original[record.id] for record in fold.train_records]
        fold.test_records = [original[record.id] for record in fold.test_records]
    Recorder.trained = []
    return data, folds


@pytest.mark.parametrize("transform", [
    lambda s: s, str.upper, lambda s: " \t" + s + "\r\n",
    lambda s: s.replace(" ", "\n\t"), lambda s: s.replace(" ", "\u00a0"),
])
def test_duplicate_in_later_fold_fails_before_any_training(transform):
    records, folds = _folds()
    train_human = next(r for r in folds[1].train_records if r.source == "human")
    test_b = next(r for r in folds[1].test_records if r.generator == "B")
    test_b.text = transform(train_human.text)
    before = deepcopy(records)
    with pytest.raises(ValueError, match="normalized text overlap") as exc:
        cross_generator_provenance(records, detector_cls=Recorder)
    assert Recorder.trained == []
    assert records == before
    assert test_b.text not in str(exc.value) and test_b.id not in str(exc.value)


def test_legacy_keeps_records_but_reports_overlap_as_unique_texts():
    records, _ = _folds()
    # The same normalized message spans classes and generators; no silent deduplication.
    for record in records:
        record.text = "Synthetic repeated message"
    rows = cross_generator_provenance(records, detector_cls=Recorder, split_mode="legacy_index")
    assert all(row.overlapping_normalized_texts == 1 for row in rows)
    assert all(row.text_overlap_profile == "lower-whitespace-v1" for row in rows)
    assert all(row.n_test_ai == 100 for row in rows)
    assert "normalized-text overlaps" in render_markdown(rows, "synthetic")


def test_within_partition_duplicates_are_not_silently_dropped():
    records, folds = _folds()
    training = [r for r in folds[0].train_records if r.source == "human"]
    training[1].text = training[0].text
    rows = cross_generator_provenance(records, detector_cls=Recorder)
    assert all(row.overlapping_normalized_texts == 0 for row in rows)
    assert all(row.n_train_human == len(training) for row in rows)


@pytest.mark.parametrize("replacement", ["HUMAN_", "human!", "ｈｕｍａｎ", "hυman"])
def test_rule_does_not_claim_semantic_or_homoglyph_deduplication(replacement):
    records, folds = _folds()
    train_human = next(r for r in folds[1].train_records if r.source == "human")
    test_b = next(r for r in folds[1].test_records if r.generator == "B")
    test_b.text = train_human.text.replace("human", replacement)
    rows = cross_generator_provenance(records, detector_cls=Recorder)
    assert all(row.overlapping_normalized_texts == 0 for row in rows)


@pytest.mark.parametrize("field,limit", [("MAX_CROSSGEN_RECORDS", 299),
                                         ("MAX_CROSSGEN_TEXT_CHARS", 1),
                                         ("MAX_CROSSGEN_FOLDS", 1),
                                         ("MAX_CROSSGEN_FOLD_WORK", 599)])
def test_text_admission_limits_stop_before_training(monkeypatch, field, limit):
    from lurebench import crossgen
    Recorder.trained = []
    monkeypatch.setattr(crossgen, field, limit)
    with pytest.raises(ValueError, match="cross-generator.*limit"):
        cross_generator_provenance(corpus(), detector_cls=Recorder)
    assert Recorder.trained == []


@pytest.mark.parametrize("text", [None, 42, [], "", " \t\r\n"])
def test_invalid_text_fails_before_training(text):
    records = corpus()
    records[0].text = text
    Recorder.trained = []
    with pytest.raises(ValueError, match="cross-generator requires"):
        cross_generator_provenance(records, detector_cls=Recorder)
    assert Recorder.trained == []


def test_inclusive_resource_boundaries_and_source_reordering(monkeypatch):
    from lurebench import crossgen
    records = corpus()
    for field, limit in (
        ("MAX_CROSSGEN_RECORDS", len(records)),
        ("MAX_CROSSGEN_TEXT_CHARS", sum(len(r.text) for r in records)),
        ("MAX_CROSSGEN_FOLDS", 2), ("MAX_CROSSGEN_FOLD_WORK", 2 * len(records)),
    ):
        monkeypatch.setattr(crossgen, field, limit)
    result = cross_generator_provenance(records, detector_cls=Recorder)
    assert result == cross_generator_provenance(list(reversed(records)), detector_cls=Recorder)


def test_cli_refusal_keeps_existing_output_and_does_not_train(tmp_path, monkeypatch, capsys):
    from lurebench.cli import main
    from lurebench.detectors.tfidf import TfidfLogisticDetector
    from lurebench.schema import save_jsonl
    records, folds = _folds()
    train_human = next(r for r in folds[1].train_records if r.source == "human")
    test_b = next(r for r in folds[1].test_records if r.generator == "B")
    test_b.text = train_human.text
    source, output = tmp_path / "corpus.jsonl", tmp_path / "previous.md"
    save_jsonl(records, source)
    output.write_bytes(b"previous reviewed report")

    def forbidden(*args, **kwargs):
        pytest.fail("invalid folds started model training")

    monkeypatch.setattr(TfidfLogisticDetector, "train", forbidden)
    before = source.read_bytes()
    assert main(["cross-generator", "-d", str(source), "--out", str(output)]) == 1
    assert "normalized text overlap" in capsys.readouterr().err
    assert output.read_bytes() == b"previous reviewed report" and source.read_bytes() == before
