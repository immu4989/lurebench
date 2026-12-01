"""External-score interchange is strict, complete, offline and non-overwriting."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from lurebench.cli import main
from lurebench.detectors.cache import ReplayDetector
from lurebench.panel import run_cached_panel, verify_cached_panel
from lurebench.predictions import (
    LIMITATIONS,
    import_predictions,
    prediction_template,
    verify_predictions,
    write_prediction_template,
)
from lurebench.schema import Lure, load_jsonl, save_jsonl


def fixture(tmp_path, *, duplicate=False, task="fraud"):
    dataset = tmp_path / "dataset.jsonl"
    save_jsonl([Lure(id=f"id-{i}", text=f"private body {i if not duplicate else i // 2}",
                    label=int(i < 2), source="ai" if i < 2 else "human",
                    typology="phishing" if i < 2 else "benign",
                    meta={"family_id": f"family-{i // 2}"}) for i in range(4)], dataset)
    value = prediction_template(dataset, task=task, name="private-detector", context="reviewed-run-1")
    for row, score in zip(value["records"], [.9, .9, None, None], strict=True):
        row.update(status="abstained" if score is None else "scored", score=score)
    predictions = tmp_path / "predictions.json"
    predictions.write_text(json.dumps(value), encoding="utf-8")
    return dataset, predictions, value


def test_template_is_body_and_label_free_pending_and_private(tmp_path):
    dataset, _, _ = fixture(tmp_path)
    output = tmp_path / "template.json"
    result = write_prediction_template(dataset, output, task="fraud", name="gateway", context="v1")
    value = json.loads(output.read_bytes())
    assert result == {"schema": "lurebench-predictions-v1", "records": 4, "status": "pending"}
    assert value["dataset_sha256"] == hashlib.sha256(dataset.read_bytes()).hexdigest()
    assert all(r["status"] == "pending" and r["score"] is None for r in value["records"])
    assert all(set(r) == {"id", "text_sha256", "status", "score"} for r in value["records"])
    assert "private body" not in output.read_text()
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError, match="pending"):
        import_predictions(dataset, output, tmp_path / "not-created")
    assert not (tmp_path / "not-created").exists()


@pytest.mark.parametrize("task", ["fraud", "provenance"])
@pytest.mark.parametrize("duplicate", [False, True])
def test_import_replays_exact_values_and_keeps_input_observations(tmp_path, task, duplicate):
    dataset, predictions, _ = fixture(tmp_path, duplicate=duplicate, task=task)
    before = predictions.read_bytes(), dataset.read_bytes()
    output = tmp_path / "imported"
    receipt = import_predictions(dataset, predictions, output)
    assert receipt["counts"] == {"records": 4, "unique_texts": 2 if duplicate else 4,
                                 "scored_records": 2, "abstained_records": 2}
    assert receipt["limitations"] == LIMITATIONS
    assert "private body" not in json.dumps(receipt)
    assert '"id-0"' not in json.dumps(receipt)
    assert str(tmp_path) not in json.dumps(receipt)
    assert hashlib.sha256((output / "scores.json").read_bytes()).hexdigest() == receipt["cache"]["sha256"]
    replay = ReplayDetector(str(output / "scores.json"), name="private-detector", task=task,
                            cache_namespace=receipt["detector"]["namespace"])
    records = load_jsonl(dataset)
    assert replay.plan(records)["replay_complete"] is True
    assert [replay.score(r) for r in records] == [.9, .9, None, None]
    snapshot = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in output.iterdir()}
    assert verify_predictions(dataset, predictions, output)["matches_replay"] is True
    assert snapshot == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in output.iterdir()}
    assert before == (predictions.read_bytes(), dataset.read_bytes())
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in output.iterdir())


MUTATIONS = [
    lambda v: v.update(extra="secret"),
    lambda v: v.update(schema=True),
    lambda v: v.update(task="quality"),
    lambda v: v.update(score_semantics="correctness"),
    lambda v: v.update(dataset_sha256="0" * 64),
    lambda v: v.update(detector={"name": "x"}),
    lambda v: v["detector"].update(context=""),
    lambda v: v["detector"].update(name="\nprivate-secret"),
    lambda v: v["detector"].update(name="\ud800"),
    lambda v: v["detector"].update(context="a" * 257),
    lambda v: v.update(records=[]),
    lambda v: v.update(records={}),
    lambda v: v["records"].pop(),
    lambda v: v["records"].append(copy.deepcopy(v["records"][0])),
    lambda v: v["records"][0].update(id="unknown-private-id"),
    lambda v: v["records"][0].update(id=[]),
    lambda v: v["records"][0].update(text_sha256="1" * 64),
    lambda v: v["records"][0].update(status="pending"),
    lambda v: v["records"][0].update(status="error", score=None),
    lambda v: v["records"][0].update(status="abstained"),
    lambda v: v["records"][0].update(score=None),
    lambda v: v["records"][0].update(score=True),
    lambda v: v["records"][0].update(score="0.9"),
    lambda v: v["records"][0].update(score=-.01),
    lambda v: v["records"][0].update(score=1.01),
    lambda v: v["records"][0].update(score=float("inf")),
    lambda v: v["records"][0].update(score=float("nan")),
    lambda v: v["records"][0].update(private="secret"),
    lambda v: v["records"][0].pop("score"),
]


@pytest.mark.parametrize("mutate", MUTATIONS)
def test_invalid_sources_fail_before_any_output(tmp_path, mutate):
    dataset, predictions, value = fixture(tmp_path)
    mutate(value)
    predictions.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError):
        import_predictions(dataset, predictions, tmp_path / "new")
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("raw", [b'{}', b'{"private-secret":0,"private-secret":1}',
                               b'\xff', b'[]', b'{"v":1e999}', b'[' * 200])
def test_invalid_json_never_echoes_values(tmp_path, raw):
    dataset, predictions, _ = fixture(tmp_path)
    predictions.write_bytes(raw)
    with pytest.raises(ValueError) as error:
        import_predictions(dataset, predictions, tmp_path / "new")
    assert "private-secret" not in str(error.value)
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("change", ["whitespace", "label", "lineage", "text"])
def test_exact_dataset_bytes_are_required(tmp_path, change):
    dataset, predictions, _ = fixture(tmp_path)
    if change == "whitespace":
        dataset.write_bytes(dataset.read_bytes() + b"\n")
    else:
        records = load_jsonl(dataset)
        if change == "label":
            records[0].label, records[0].typology = 0, "benign"
        elif change == "lineage":
            records[0].meta["family_id"] = "new-family"
        else:
            records[0].text += " changed"
        save_jsonl(records, dataset)
    with pytest.raises(ValueError, match="exact dataset"):
        import_predictions(dataset, predictions, tmp_path / "new")


def test_identical_text_conflicts_and_hash_collision_are_not_silently_merged(tmp_path, monkeypatch):
    import lurebench.predictions as module

    dataset, predictions, value = fixture(tmp_path, duplicate=True)
    value["records"][1]["score"] = .8
    predictions.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="conflicting outcomes"):
        import_predictions(dataset, predictions, tmp_path / "new")
    value["records"][1].update(score=None, status="abstained")
    predictions.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="conflicting outcomes"):
        import_predictions(dataset, predictions, tmp_path / "new")
    value["records"][1].update(score=.9, status="scored")
    predictions.write_text(json.dumps(value))
    monkeypatch.setattr(module, "_key", lambda *a: "forced-collision")
    with pytest.raises(ValueError, match="collide"):
        import_predictions(dataset, predictions, tmp_path / "new")


def test_all_abstained_is_complete_and_zero_is_a_scored_value(tmp_path):
    dataset, predictions, value = fixture(tmp_path)
    for row in value["records"]:
        row.update(status="abstained", score=None)
    predictions.write_text(json.dumps(value))
    assert import_predictions(dataset, predictions, tmp_path / "all-null")["counts"]["abstained_records"] == 4
    value["records"][0].update(status="scored", score=0)
    predictions.write_text(json.dumps(value))
    assert import_predictions(dataset, predictions, tmp_path / "one-zero")["counts"]["scored_records"] == 1


@pytest.mark.parametrize("which", ["dataset", "predictions", "output-parent", "bundle", "cache"])
def test_symlinks_rejected(tmp_path, which):
    dataset, predictions, _ = fixture(tmp_path)
    output = tmp_path / "new"
    if which in {"bundle", "cache"}:
        import_predictions(dataset, predictions, output)
        target = output if which == "bundle" else output / "scores.json"
        renamed = tmp_path / "real"
        target.rename(renamed)
        target.symlink_to(renamed)
        with pytest.raises(ValueError):
            verify_predictions(dataset, predictions, output)
        return
    target = dataset if which == "dataset" else predictions
    if which == "output-parent":
        alias = tmp_path / "parent-link"
        alias.symlink_to(tmp_path, target_is_directory=True)
        output = alias / "new"
    else:
        renamed = tmp_path / "real.json"
        target.rename(renamed)
        target.symlink_to(renamed)
    with pytest.raises(ValueError):
        import_predictions(dataset, predictions, output)


def test_no_overwrite_even_for_empty_directory_or_dangling_symlink(tmp_path):
    dataset, predictions, _ = fixture(tmp_path)
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(FileExistsError):
        import_predictions(dataset, predictions, output)
    assert list(output.iterdir()) == []
    for target in (dataset, predictions):
        before = target.read_bytes()
        with pytest.raises(FileExistsError):
            write_prediction_template(dataset, target, task="fraud", name="x", context="v1")
        assert target.read_bytes() == before
    link = tmp_path / "dangling"
    link.symlink_to(tmp_path / "absent")
    with pytest.raises(FileExistsError):
        write_prediction_template(dataset, link, task="fraud", name="x", context="v1")
    assert link.is_symlink() and not (tmp_path / "absent").exists()
    assert not list(tmp_path.glob(".predictions-*"))


def test_disk_failures_do_not_publish_partial_files_or_a_success_receipt(tmp_path, monkeypatch):
    import lurebench.predictions as module

    dataset, predictions, _ = fixture(tmp_path)
    real_link = module.os.link

    def fail_receipt(source, target):
        if Path(target).name == "import.json":
            raise OSError("injected I/O error")
        return real_link(source, target)

    monkeypatch.setattr(module.os, "link", fail_receipt)
    output = tmp_path / "new"
    with pytest.raises(OSError):
        import_predictions(dataset, predictions, output)
    assert {p.name for p in output.iterdir()} == {"scores.json"}
    with pytest.raises(ValueError):
        verify_predictions(dataset, predictions, output)
    monkeypatch.setattr(module.os, "fsync", lambda *a: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        write_prediction_template(dataset, tmp_path / "template", task="fraud", name="x", context="v1")
    assert not (tmp_path / "template").exists()
    assert not list(tmp_path.glob(".predictions-*"))


@pytest.mark.parametrize("which", ["scores.json", "import.json"])
def test_verification_detects_even_formatting_tampering(tmp_path, which):
    dataset, predictions, _ = fixture(tmp_path)
    output = tmp_path / "new"
    import_predictions(dataset, predictions, output)
    target = output / which
    target.write_bytes(target.read_bytes() + b" ")
    assert verify_predictions(dataset, predictions, output)["matches_replay"] is False


def test_source_reordering_and_context_change_bind_distinct_namespaces(tmp_path):
    dataset, predictions, value = fixture(tmp_path)
    first = import_predictions(dataset, predictions, tmp_path / "first")
    value["records"].reverse()
    predictions.write_text(json.dumps(value))
    second = import_predictions(dataset, predictions, tmp_path / "second")
    value["detector"]["context"] = "v2"
    predictions.write_text(json.dumps(value))
    third = import_predictions(dataset, predictions, tmp_path / "third")
    assert len({r["detector"]["namespace"] for r in (first, second, third)}) == 3
    assert first["counts"] == second["counts"] == third["counts"]


@pytest.mark.parametrize("kind", ["empty", "duplicate-id", "blank-text", "record-limit", "byte-limit"])
def test_dataset_resource_and_identity_limits(tmp_path, monkeypatch, kind):
    import lurebench.predictions as module

    dataset, _, _ = fixture(tmp_path)
    records = load_jsonl(dataset)
    if kind == "empty":
        records = []
    elif kind == "duplicate-id":
        records[1].id = records[0].id
    elif kind == "blank-text":
        records[0].text = " \n"
    elif kind == "record-limit":
        monkeypatch.setattr(module, "MAX_RECORDS", 3)
    else:
        monkeypatch.setattr(module, "MAX_DATASET_BYTES", 10)
    save_jsonl(records, dataset)
    with pytest.raises(ValueError):
        prediction_template(dataset, task="fraud", name="x", context="v1")


def test_cli_to_panel_to_reproduction_without_provider_calls(tmp_path, monkeypatch, capsys):
    import lurebench.cli as cli
    import lurebench.detectors as detectors

    monkeypatch.setattr(cli, "get_detector", lambda *a, **k: pytest.fail("live detector"))
    monkeypatch.setattr(detectors, "get_detector", lambda *a, **k: pytest.fail("live detector"))
    dataset, predictions, value = fixture(tmp_path)
    descriptors = []
    for identifier in ("baseline", "candidate"):
        value["detector"]["name"] = identifier
        if identifier == "baseline":
            for row in value["records"]:
                row.update(status="scored", score=.1)
        else:
            for row, score in zip(value["records"], [.9, .9, .1, None], strict=True):
                row.update(status="abstained" if score is None else "scored", score=score)
        source = tmp_path / f"{identifier}-predictions.json"
        source.write_text(json.dumps(value))
        bundle = tmp_path / identifier
        assert main(["import-predictions", "-d", str(dataset), "--predictions", str(source),
                     "--out", str(bundle)]) == 0
        receipt = json.loads(capsys.readouterr().out)
        assert main(["verify-predictions", "-d", str(dataset), "--predictions", str(source),
                     "--bundle", str(bundle)]) == 0
        assert json.loads(capsys.readouterr().out)["matches_replay"] is True
        descriptors.append({"id": identifier, "name": identifier, "threshold": .5,
                            "cache": f"{identifier}/scores.json",
                            "namespace": receipt["detector"]["namespace"]})
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"schema_version": 1, "task": "fraud", "pairing_unit": "lineage",
                               "baseline": descriptors[0], "candidates": descriptors[1:]}))
    report = run_cached_panel(dataset, plan)
    assert report["all_models_coanswered"]["records"] == 3
    assert report["comparisons"]["candidate"]["overall"]["coanswered_accuracy_delta"] == 2 / 3
    report_path = tmp_path / "panel.json"
    report_path.write_text(json.dumps(report))
    assert verify_cached_panel(dataset, plan, report_path)["matches_replay"] is True
    assert main(["prepare-predictions", "-d", str(dataset), "--task", "fraud",
                 "--detector-name", "new", "--context", "v1", "--out", str(predictions)]) == 2
    assert "not overwritten" in capsys.readouterr().err


def test_cli_failure_is_redacted_and_verify_mismatch_is_exit_one(tmp_path, capsys):
    dataset, predictions, _ = fixture(tmp_path)
    output = tmp_path / "new"
    import_predictions(dataset, predictions, output)
    (output / "import.json").write_text("private-secret")
    assert main(["verify-predictions", "-d", str(dataset), "--predictions", str(predictions),
                 "--bundle", str(output)]) == 1
    assert json.loads(capsys.readouterr().out)["matches_replay"] is False
    predictions.write_text('{"private-secret":0,"private-secret":1}')
    assert main(["import-predictions", "-d", str(dataset), "--predictions", str(predictions),
                 "--out", str(tmp_path / "other")]) == 2
    captured = capsys.readouterr()
    assert not captured.out and "private-secret" not in captured.err


def test_portable_json_schema_validates_templates_and_completed_sources(tmp_path):
    jsonschema = pytest.importorskip("jsonschema")
    dataset, _, value = fixture(tmp_path)
    schema = json.loads((Path(__file__).resolve().parents[1] /
                         "spec/external-predictions-v1.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    validator.validate(value)
    validator.validate(prediction_template(dataset, task="provenance", name="x", context="v1"))
    for patch in ({"score": True}, {"score": "0.9"}, {"score": None}, {"status": "error"}):
        bad = copy.deepcopy(value)
        bad["records"][0].update(patch)
        assert list(validator.iter_errors(bad))


def test_reproducible_external_predictions_tutorial(tmp_path):
    from scripts.run_prediction_demo import run_demo

    first, second = tmp_path / "first", tmp_path / "second"
    assert run_demo(first) == run_demo(second)
    def files(root):
        return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}

    assert files(first) == files(second)
    assert json.loads((first / "tutorial.json").read_bytes())["demonstration"]["synthetic"] is True
    assert verify_cached_panel(first / "messages.jsonl", first / "plan.json",
                               first / "report.json")["matches_replay"] is True
    with pytest.raises(FileExistsError):
        run_demo(first)


def test_prediction_byte_limit_and_regular_file_intake(tmp_path, monkeypatch):
    import lurebench.predictions as module

    dataset, predictions, _ = fixture(tmp_path)
    monkeypatch.setattr(module, "MAX_PREDICTION_BYTES", 10)
    with pytest.raises(ValueError):
        import_predictions(dataset, predictions, tmp_path / "new")
    with pytest.raises(ValueError):
        write_prediction_template(dataset, tmp_path / "template", task="fraud", name="x", context="v1")
    assert not (tmp_path / "template").exists()
    with pytest.raises(ValueError):
        import_predictions(dataset, tmp_path, tmp_path / "new")
    if hasattr(os, "mkfifo"):
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)
        with pytest.raises(ValueError):
            import_predictions(dataset, pipe, tmp_path / "new")
