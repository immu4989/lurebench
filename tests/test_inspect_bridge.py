"""The Inspect bridge preserves score meaning and refuses lossy trial conversion."""
import copy
import json
import os
from pathlib import Path

import pytest

from lurebench.cli import main
from lurebench.inspect_bridge import (
    INSPECT_VERSION,
    LIMITATIONS,
    convert_inspect_predictions,
    verify_inspect_predictions,
)
from lurebench.predictions import import_predictions, verify_predictions

FIXTURE = Path(__file__).parent / "fixtures/inspect"


@pytest.fixture
def sources(tmp_path):
    dataset = tmp_path / "messages.jsonl"
    dataset.write_bytes((FIXTURE / "messages.jsonl").read_bytes())
    log = tmp_path / "inspect.json"
    log.write_bytes((FIXTURE / "probabilities.json").read_bytes())
    return dataset, log


def test_conversion_import_and_read_only_reproduction(sources, tmp_path):
    dataset, log = sources
    output = tmp_path / "predictions.json"
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in sources}
    result = convert_inspect_predictions(dataset, log, output)
    assert result["inspect_version"] == INSPECT_VERSION
    assert result["records"] == 2 and result["limitations"] == LIMITATIONS
    value = json.loads(output.read_bytes())
    assert [r["score"] for r in value["records"]] == [0.8, 0.2]
    assert result["sources"]["inspect_log_sha256"] in value["detector"]["context"]
    assert all(r["status"] == "scored" for r in value["records"])
    assert b"Synthetic test:" not in output.read_bytes()
    assert b"target" not in output.read_bytes()
    assert str(tmp_path) not in json.dumps(result)
    assert verify_inspect_predictions(dataset, log, output)["matches_replay"]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in sources}
    if os.name == "posix":
        assert output.stat().st_mode & 0o777 == 0o600
    bundle = tmp_path / "imported"
    import_predictions(dataset, output, bundle)
    assert verify_predictions(dataset, output, bundle)["matches_replay"]


MUTATIONS = [
    lambda v: v.update(version=True),
    lambda v: v.update(version=3),
    lambda v: v.update(status="error"),
    lambda v: v.update(status="started"),
    lambda v: v.update(invalidated=0),
    lambda v: v.update(invalidated=True),
    lambda v: v.update(error={"message": "private"}),
    lambda v: v.update(log_updates=[{"edit": "private"}]),
    lambda v: v.update(config_updates=[{}]),
    lambda v: v.update(reductions=[{}]),
    lambda v: v["eval"]["packages"].update(inspect_ai="0.3.292"),
    lambda v: v["eval"].update(run_id=""),
    lambda v: v["eval"].update(model="private\nsecret"),
    lambda v: v["eval"].update(shards={}),
    lambda v: v["eval"]["config"].update(epochs=2),
    lambda v: v["eval"]["config"].update(epochs=True),
    lambda v: v["eval"]["config"].update(retry_on_error=1),
    lambda v: v["eval"]["config"].update(retry_on_error=False),
    lambda v: v["eval"]["config"].update(limit=1),
    lambda v: v["eval"]["config"].update(sample_id=["synthetic-1"]),
    lambda v: v["eval"]["config"].update(log_samples=False),
    lambda v: v["eval"].update(metadata={}),
    lambda v: v["eval"]["metadata"]["lurebench"].update(score_semantics="correctness"),
    lambda v: v["eval"]["metadata"]["lurebench"].update(task="safety"),
    lambda v: v["eval"]["metadata"]["lurebench"].update(dataset_sha256="0" * 64),
    lambda v: v["eval"]["metadata"]["lurebench"].update(private_extra="secret"),
    lambda v: v["eval"]["metadata"]["lurebench"].update(scorer="accuracy"),
    lambda v: v["eval"]["dataset"].update(samples=1),
    lambda v: v["eval"]["dataset"].update(sample_ids=["synthetic-1"]),
    lambda v: v["eval"]["dataset"].update(sample_ids=["synthetic-1", "synthetic-1"]),
    lambda v: v["eval"]["dataset"].update(sample_ids=[1, 2]),
    lambda v: v.update(total_samples=1),
    lambda v: v["results"].update(total_samples=1),
    lambda v: v["results"].update(completed_samples=1),
    lambda v: v["results"].update(logged_samples=1),
    lambda v: v["results"].update(early_stopping={}),
    lambda v: v["results"]["scores"].append(copy.deepcopy(v["results"]["scores"][0])),
    lambda v: v["results"]["scores"][0].update(scored_samples=1),
    lambda v: v["results"]["scores"][0].update(unscored_samples=1),
    lambda v: v["results"]["scores"][0].update(reducer="mean"),
    lambda v: v["samples"].pop(),
    lambda v: v["samples"][1].update(id="synthetic-1"),
    lambda v: v["samples"][0].update(id=1),
    lambda v: v["samples"][0].update(id=["synthetic-1"]),
    lambda v: v["samples"][0].update(epoch=2),
    lambda v: v["samples"][0].update(epoch=True),
    lambda v: v["samples"][0].update(input="changed private input"),
    lambda v: v["samples"][0].update(input=[{"role": "user", "content": "message"}]),
    lambda v: v["samples"][0].update(error={}),
    lambda v: v["samples"][0].update(invalidation={}),
    lambda v: v["samples"][0].update(limit={"type": "time"}),
    lambda v: v["samples"][0].update(error_retries=[{}]),
    lambda v: v["samples"][0].update(model_fallbacks=[{}]),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(history=[{}]),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(reason="excluded"),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(metadata={"unscored_reason": "refusal"}),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value="C"),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value="0.8"),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=True),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=80),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=None),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=float("nan")),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value=float("inf")),
    lambda v: v["samples"][0]["scores"]["fraud_probability"].update(value={}),
]


@pytest.mark.parametrize("mutation", MUTATIONS)
def test_unsupported_or_incomplete_logs_reject_before_output(sources, tmp_path, mutation):
    dataset, log = sources
    value = json.loads(log.read_bytes())
    mutation(value)
    log.write_text(json.dumps(value))
    output = tmp_path / "not-created.json"
    with pytest.raises(ValueError):
        convert_inspect_predictions(dataset, log, output)
    assert not output.exists()


@pytest.mark.parametrize("payload", [b'{"x":0,"x":1}', b'{"x":1e999}', b'\xff', b'PK\x03\x04',
                                    b'[' * 200, b'{"x":"\\ud800"}'])
def test_invalid_json_and_binary_logs_reject(sources, tmp_path, payload):
    dataset, log = sources
    log.write_bytes(payload)
    with pytest.raises(ValueError):
        convert_inspect_predictions(dataset, log, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_reordering_joins_by_exact_id_and_commits_source_bytes(sources, tmp_path):
    dataset, log = sources
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    convert_inspect_predictions(dataset, log, first)
    value = json.loads(log.read_bytes())
    value["samples"].reverse()
    log.write_text(json.dumps(value))
    convert_inspect_predictions(dataset, log, second)
    a, b = json.loads(first.read_bytes()), json.loads(second.read_bytes())
    assert a["records"] == b["records"]
    assert a["detector"]["context"] != b["detector"]["context"]
    assert not verify_inspect_predictions(dataset, log, first)["matches_replay"]


def test_changed_predictions_fail_without_repair(sources, tmp_path):
    dataset, log = sources
    output = tmp_path / "predictions.json"
    convert_inspect_predictions(dataset, log, output)
    value = json.loads(output.read_bytes())
    value["records"][0]["score"] = 0.1
    output.write_text(json.dumps(value))
    before = output.read_bytes(), output.stat().st_mtime_ns
    assert not verify_inspect_predictions(dataset, log, output)["matches_replay"]
    assert before == (output.read_bytes(), output.stat().st_mtime_ns)


def test_existing_output_is_never_overwritten(sources, tmp_path):
    dataset, log = sources
    output = tmp_path / "retained.json"
    output.write_text("retained")
    with pytest.raises(FileExistsError):
        convert_inspect_predictions(dataset, log, output)
    assert output.read_text() == "retained"


def test_cli_exit_codes_and_private_errors(sources, tmp_path, capsys):
    dataset, log = sources
    output = tmp_path / "predictions.json"
    args = ["--dataset", str(dataset), "--log", str(log)]
    assert main(["convert-inspect-predictions", *args, "--out", str(output)]) == 0
    assert main(["verify-inspect-predictions", *args, "--predictions", str(output)]) == 0
    output.write_text("{}")
    assert main(["verify-inspect-predictions", *args, "--predictions", str(output)]) == 1
    log.write_text('{"private-secret":0,"private-secret":1}')
    assert main(["convert-inspect-predictions", *args, "--out", str(output)]) == 2
    assert "private-secret" not in capsys.readouterr().err


def identity_reduction(value):
    return [{"scorer": "fraud_probability", "samples": [
        {"sample_id": s["id"], **copy.deepcopy(s["scores"]["fraud_probability"])}
        for s in value["samples"]
    ]}]


def test_single_epoch_identity_copy_is_verified_not_reduced(sources, tmp_path):
    dataset, log = sources
    value = json.loads(log.read_bytes())
    value["reductions"] = identity_reduction(value)
    value["reductions"][0]["samples"].reverse()
    log.write_text(json.dumps(value))
    output = tmp_path / "predictions.json"
    convert_inspect_predictions(dataset, log, output)
    assert [r["score"] for r in json.loads(output.read_bytes())["records"]] == [0.8, 0.2]


@pytest.mark.parametrize("mutation", [
    lambda v: v["reductions"].append(copy.deepcopy(v["reductions"][0])),
    lambda v: v["reductions"][0].update(reducer="mean"),
    lambda v: v["reductions"][0].update(scorer="different"),
    lambda v: v["reductions"][0]["samples"].pop(),
    lambda v: v["reductions"][0]["samples"][0].update(sample_id=1),
    lambda v: v["reductions"][0]["samples"][0].update(sample_id="synthetic-2"),
    lambda v: v["reductions"][0]["samples"][0].update(value=0.9),
    lambda v: v["reductions"][0]["samples"][0].update(value=True),
    lambda v: v["reductions"][0]["samples"][0].update(history=[{}]),
    lambda v: v["reductions"][0]["samples"][0].update(reason="zeroed"),
    lambda v: v["metadata"]["lurebench"].update(task="provenance"),
    lambda v: v["results"].update(sample_reductions=[]),
    lambda v: v["samples"][0].update(score={"value": 0.1}),
    lambda v: v["samples"][0].update(transcript={}),
])
def test_identity_and_legacy_contradictions_fail(sources, tmp_path, mutation):
    dataset, log = sources
    value = json.loads(log.read_bytes())
    value["reductions"] = identity_reduction(value)
    mutation(value)
    log.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        convert_inspect_predictions(dataset, log, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_provenance_task_stays_explicit_without_inverting_scores(sources, tmp_path):
    dataset, log = sources
    value = json.loads(log.read_bytes())
    value["eval"]["metadata"]["lurebench"]["task"] = "provenance"
    value["metadata"]["lurebench"]["task"] = "provenance"
    log.write_text(json.dumps(value))
    output = tmp_path / "predictions.json"
    convert_inspect_predictions(dataset, log, output)
    result = json.loads(output.read_bytes())
    assert result["task"] == "provenance"
    assert [r["score"] for r in result["records"]] == [0.8, 0.2]


def test_conflicting_duplicate_text_is_not_collapsed(sources, tmp_path):
    import hashlib

    dataset, log = sources
    records = [json.loads(line) for line in dataset.read_text().splitlines()]
    records[1]["text"] = records[0]["text"]
    dataset.write_text("".join(json.dumps(row) + "\n" for row in records))
    value = json.loads(log.read_bytes())
    value["samples"][1]["input"] = records[0]["text"]
    digest = hashlib.sha256(dataset.read_bytes()).hexdigest()
    value["eval"]["metadata"]["lurebench"]["dataset_sha256"] = digest
    value["metadata"]["lurebench"]["dataset_sha256"] = digest
    log.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="conflicting outcomes"):
        convert_inspect_predictions(dataset, log, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_log_byte_limit_applies_before_json_parsing(sources, tmp_path, monkeypatch):
    from lurebench import inspect_bridge

    dataset, log = sources
    monkeypatch.setattr(inspect_bridge, "MAX_LOG_BYTES", 32)
    def forbidden(*args, **kwargs):
        raise AssertionError("oversized log must not reach JSON parsing")
    monkeypatch.setattr(inspect_bridge, "loads_strict_json", forbidden)
    with pytest.raises(ValueError):
        convert_inspect_predictions(dataset, log, tmp_path / "absent")


def test_log_symlink_is_not_followed(sources, tmp_path):
    dataset, log = sources
    link = tmp_path / "link.json"
    link.symlink_to(log)
    with pytest.raises(ValueError):
        convert_inspect_predictions(dataset, link, tmp_path / "absent")


def test_declared_profile_and_converted_predictions_match_published_schemas(sources, tmp_path):
    import jsonschema

    dataset, log = sources
    spec = Path(__file__).parents[1] / "spec"
    declaration = json.loads(log.read_bytes())["eval"]["metadata"]["lurebench"]
    schema = json.loads((spec / "inspect-probability-profile-v1.schema.json").read_bytes())
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(declaration, schema)
    output = tmp_path / "predictions.json"
    convert_inspect_predictions(dataset, log, output)
    jsonschema.validate(json.loads(output.read_bytes()),
                        json.loads((spec / "external-predictions-v1.schema.json").read_bytes()))
