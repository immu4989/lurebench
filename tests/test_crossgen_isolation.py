"""Ordinary mutable integrations must not corrupt callers or later folds."""

from copy import deepcopy

import pytest
from test_crossgen_lineage import corpus

from lurebench.crossgen import cross_generator_provenance


class Constant:
    @classmethod
    def train(cls, records, task):
        return cls()

    def score(self, record):
        return .5


@pytest.mark.parametrize("mode", ["lineage_disjoint", "legacy_index"])
@pytest.mark.parametrize("phase", ["train", "score"])
def test_callback_mutation_does_not_change_corpus_or_later_folds(mode, phase):
    records = corpus()
    for record in records:
        record.meta["nested"] = {"review": ["original"]}
        record.persuasion = ["authority"]
    before = deepcopy(records)
    expected = cross_generator_provenance(records, detector_cls=Constant, split_mode=mode)

    def mutate(record):
        record.id = "changed"
        record.source = "ai" if record.source == "human" else "human"
        record.text = "changed text"
        record.generator = "changed generator"
        record.label = 0
        record.meta["nested"]["review"].append("changed")
        record.meta["rewrite_of"] = "changed ancestor"
        record.persuasion.append("changed")

    class Mutating(Constant):
        @classmethod
        def train(cls, training, task):
            if phase == "train":
                for record in training:
                    mutate(record)
                training.clear()
            return cls()

        def score(self, record):
            if phase == "score":
                mutate(record)
            return .5

    assert cross_generator_provenance(records, detector_cls=Mutating, split_mode=mode) == expected
    assert records == before


@pytest.mark.parametrize("field,value", [("label", True), ("source", "unknown"),
                                        ("meta", None), ("text", "\ud800")])
def test_all_mutated_records_revalidate_before_callbacks(field, value):
    records = corpus()
    setattr(records[-1], field, value)

    class Forbidden(Constant):
        @classmethod
        def train(cls, records, task):
            pytest.fail("invalid late record reached training")

    with pytest.raises(ValueError, match="not a valid copyable Lure"):
        cross_generator_provenance(records, detector_cls=Forbidden)


@pytest.mark.parametrize("phase", ["train", "score"])
def test_failure_after_mutation_does_not_change_callers(phase):
    records = corpus()
    before = deepcopy(records)

    class Failing(Constant):
        @classmethod
        def train(cls, training, task):
            if phase == "train":
                training[0].meta["new"] = ["mutation before failure"]
                raise RuntimeError("synthetic callback failure")
            return cls()

        def score(self, record):
            record.text = "mutation before failure"
            raise RuntimeError("synthetic callback failure")

    with pytest.raises(RuntimeError, match="synthetic callback failure"):
        cross_generator_provenance(records, detector_cls=Failing)
    assert records == before
