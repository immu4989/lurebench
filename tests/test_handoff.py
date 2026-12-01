"""Label-withheld exports separate fields, bind exact inputs and never execute models."""

import copy
import hashlib
import hmac
import json
import os
import socket
from pathlib import Path

import pytest

from lurebench import handoff
from lurebench.cli import main
from lurebench.detectors.cache import ReplayDetector
from lurebench.predictions import import_predictions
from lurebench.schema import Lure, load_jsonl, save_jsonl


def fixture(tmp_path, *, task="fraud", duplicate=False):
    dataset = tmp_path / "private-source.jsonl"
    records = [Lure(id=f"PRIVATE-ORIGINAL-ID-{i}", text=f"Synthetic message {i if not duplicate else i // 2}",
                    label=i % 2, source="human" if i % 2 else "ai",
                    typology="benign" if i % 2 == 0 else "phishing",
                    meta={"family_id": f"PRIVATE-FAMILY-{i}", "owner": "PRIVATE-OWNER"})
               for i in range(4)]
    save_jsonl(records, dataset)
    bundle = tmp_path / "handoff"
    report = handoff.prepare_handoff(dataset, bundle, task=task, name="reviewed-model", context="v1")
    request = json.loads((bundle / "share/request.json").read_bytes())
    value = json.loads((bundle / "share/response-template.json").read_bytes())
    score_by_id = {r["id"]: .1 + .2 * int(r["text"][-1]) for r in request["records"]}
    for row in value["records"]:
        row.update(status="scored", score=score_by_id[row["id"]])
    value["records"].reverse()  # Position is not identity.
    response = tmp_path / "returned-response.json"
    response.write_text(json.dumps(value))
    return dataset, bundle, response, report


def test_share_contains_only_explicit_fields_and_opaque_reordered_ids(tmp_path):
    dataset, bundle, _, report = fixture(tmp_path)
    request_raw = (bundle / "share/request.json").read_bytes()
    request = json.loads(request_raw)
    assert set(request) == {"schema", "task", "score_semantics", "positive_class",
                            "detector", "records"}
    assert all(set(row) == {"id", "text"} for row in request["records"])
    assert [r["id"] for r in request["records"]] == sorted(r["id"] for r in request["records"])
    assert all(len(r["id"]) == 64 for r in request["records"])
    assert {r["text"] for r in request["records"]} == {r.text for r in load_jsonl(dataset)}
    assert b"PRIVATE-ORIGINAL" not in request_raw and b"PRIVATE-FAMILY" not in request_raw
    assert b"PRIVATE-OWNER" not in request_raw and b"dataset_sha256" not in request_raw
    plan = json.loads((bundle / "private/plan.json").read_bytes())
    assert plan["mapping_secret_hex"] not in request_raw.decode()
    assert plan["mapping_secret_hex"] not in json.dumps(report)
    assert report["request_sha256"] == hashlib.sha256(request_raw).hexdigest()
    assert "Synthetic message" not in json.dumps(report)


def test_pseudonym_derivation_has_independent_reference_and_fresh_secrets(tmp_path):
    dataset, bundle, _, _ = fixture(tmp_path)
    plan = json.loads((bundle / "private/plan.json").read_bytes())
    expected = []
    for row in load_jsonl(dataset):
        material = {"profile": handoff.REQUEST_SCHEMA, "id": row.id,
                    "text_sha256": hashlib.sha256(row.text.encode()).hexdigest()}
        raw = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        expected.append(hmac.new(bytes.fromhex(plan["mapping_secret_hex"]), raw, "sha256").hexdigest())
    actual = json.loads((bundle / "share/request.json").read_bytes())
    assert sorted(expected) == [r["id"] for r in actual["records"]]
    other = tmp_path / "second"
    handoff.prepare_handoff(dataset, other, task="fraud", name="reviewed-model", context="v1")
    assert (other / "share/request.json").read_bytes() != (bundle / "share/request.json").read_bytes()


@pytest.mark.parametrize("task", ["fraud", "provenance"])
@pytest.mark.parametrize("duplicate", [False, True])
def test_roundtrip_rejoins_by_identity_and_replays_existing_cache(tmp_path, task, duplicate):
    dataset, bundle, response, _ = fixture(tmp_path, task=task, duplicate=duplicate)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in bundle.rglob("*.json")}
    assert handoff.verify_handoff(dataset, bundle)["matches_replay"]
    predictions = tmp_path / "predictions.json"
    report = handoff.convert_handoff(dataset, bundle, response, predictions)
    imported = tmp_path / "imported"
    receipt = import_predictions(dataset, predictions, imported)
    replay = ReplayDetector(str(imported / "scores.json"), name="reviewed-model", task=task,
                            cache_namespace=receipt["detector"]["namespace"])
    expected = [.1 + .2 * (i if not duplicate else i // 2) for i in range(4)]
    assert [replay.score(r) for r in load_jsonl(dataset)] == expected
    assert handoff.verify_handoff_predictions(dataset, bundle, response, predictions)["matches_replay"]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before}
    assert "PRIVATE-ORIGINAL" not in json.dumps(report)
    assert "Synthetic message" not in json.dumps(report)
    if os.name == "posix":
        assert bundle.stat().st_mode & 0o777 == 0o700
        assert all(p.stat().st_mode & 0o777 == 0o600 for p in bundle.rglob("*.json"))
        assert predictions.stat().st_mode & 0o777 == 0o600


MUTATIONS = [
    lambda v: v.update(extra="PRIVATE"), lambda v: v.update(schema=True),
    lambda v: v.update(task="provenance"), lambda v: v.update(score_semantics="correctness"),
    lambda v: v.update(positive_class="benign"),
    lambda v: v.update(request_sha256="f" * 64),
    lambda v: v["detector"].update(context="changed"),
    lambda v: v["detector"].update(name="changed"), lambda v: v.update(records={}),
    lambda v: v["records"].pop(), lambda v: v["records"].append(copy.deepcopy(v["records"][0])),
    lambda v: v["records"].__setitem__(1, copy.deepcopy(v["records"][0])),
    lambda v: v["records"][0].update(id="PRIVATE-ORIGINAL-ID-0"),
    lambda v: v["records"][0].update(id=[]),
    lambda v: v["records"][0].update(text_sha256="f" * 64),
    lambda v: v["records"][0].update(score=True), lambda v: v["records"][0].update(score=".5"),
    lambda v: v["records"][0].update(score=float("nan")),
    lambda v: v["records"][0].update(score=float("inf")),
    lambda v: v["records"][0].update(score=1.1), lambda v: v["records"][0].update(score=None),
    lambda v: v["records"][0].update(status="pending", score=None),
    lambda v: v["records"][0].update(status="error", score=None),
    lambda v: v["records"][0].update(status="abstained"),
    lambda v: v["records"][0].update(private="PRIVATE"),
]


@pytest.mark.parametrize("mutate", MUTATIONS)
def test_invalid_returned_scores_fail_without_output(tmp_path, mutate):
    dataset, bundle, response, _ = fixture(tmp_path)
    value = json.loads(response.read_bytes())
    mutate(value)
    response.write_text(json.dumps(value))
    output = tmp_path / "never-created.json"
    with pytest.raises(ValueError):
        handoff.convert_handoff(dataset, bundle, response, output)
    assert not output.exists()


def test_all_abstentions_remain_explicit_not_benign(tmp_path):
    dataset, bundle, response, _ = fixture(tmp_path)
    value = json.loads(response.read_bytes())
    for row in value["records"]:
        row.update(status="abstained", score=None)
    response.write_text(json.dumps(value))
    output = tmp_path / "predictions.json"
    handoff.convert_handoff(dataset, bundle, response, output)
    assert all(r["status"] == "abstained" and r["score"] is None
               for r in json.loads(output.read_bytes())["records"])


@pytest.mark.parametrize("target", ["share/request.json", "share/response-template.json"])
def test_modified_shared_files_fail_readonly_replay_and_block_conversion(tmp_path, target):
    dataset, bundle, response, _ = fixture(tmp_path)
    path = bundle / target
    changed = path.read_bytes() + b" "
    path.write_bytes(changed)
    assert not handoff.verify_handoff(dataset, bundle)["matches_replay"]
    with pytest.raises(ValueError, match="changed"):
        handoff.convert_handoff(dataset, bundle, response, tmp_path / "none.json")
    assert path.read_bytes() == changed


@pytest.mark.parametrize("field", ["schema", "mapping_secret_hex", "dataset_sha256",
                                   "request_sha256", "template_sha256", "task"])
def test_private_plan_binding_changes_fail_closed(tmp_path, field):
    dataset, bundle, _, _ = fixture(tmp_path)
    path = bundle / "private/plan.json"
    plan = json.loads(path.read_bytes())
    plan[field] = "f" * 64
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError):
        handoff.verify_handoff(dataset, bundle)


def test_conflicting_scores_for_identical_text_are_not_collapsed(tmp_path):
    dataset, bundle, response, _ = fixture(tmp_path, duplicate=True)
    value = json.loads(response.read_bytes())
    value["records"][0]["score"] = .99
    response.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="conflicting"):
        handoff.convert_handoff(dataset, bundle, response, tmp_path / "none.json")


def test_changed_source_bytes_reject_even_if_semantics_unchanged(tmp_path):
    dataset, bundle, _, _ = fixture(tmp_path)
    dataset.write_bytes(dataset.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="exact dataset"):
        handoff.verify_handoff(dataset, bundle)


def test_existing_output_is_never_replaced(tmp_path):
    dataset, bundle, response, _ = fixture(tmp_path)
    before = (bundle / "private/plan.json").read_bytes()
    with pytest.raises(FileExistsError):
        handoff.prepare_handoff(dataset, bundle, task="fraud", name="m", context="c")
    assert before == (bundle / "private/plan.json").read_bytes()
    output = tmp_path / "existing.json"
    output.write_bytes(b"retained evidence")
    with pytest.raises(FileExistsError):
        handoff.convert_handoff(dataset, bundle, response, output)
    assert output.read_bytes() == b"retained evidence"


def test_private_plan_requires_private_permissions(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX permission semantics")
    dataset, bundle, _, _ = fixture(tmp_path)
    (bundle / "private/plan.json").chmod(0o644)
    with pytest.raises(ValueError, match="group or world"):
        handoff.verify_handoff(dataset, bundle)


def test_cli_exit_codes_and_redaction(tmp_path, capsys):
    dataset, bundle, response, _ = fixture(tmp_path)
    common = ["--dataset", str(dataset), "--bundle", str(bundle)]
    assert main(["verify-handoff", *common]) == 0
    output = tmp_path / "predictions.json"
    assert main(["convert-handoff", *common, "--response", str(response), "--out", str(output)]) == 0
    output.write_bytes(output.read_bytes() + b" ")
    assert main(["verify-handoff-predictions", *common, "--response", str(response),
                 "--predictions", str(output)]) == 1
    response.write_text('{"private secret": NaN}')
    assert main(["convert-handoff", *common, "--response", str(response), "--out", str(output)]) == 2
    captured = capsys.readouterr()
    assert "private secret" not in captured.err and str(tmp_path) not in captured.err


def test_offline_conversion_does_not_generate_new_seed_or_call_model(tmp_path, monkeypatch):
    import lurebench.detectors
    dataset, bundle, response, _ = fixture(tmp_path)
    def forbidden(*args, **kwargs):
        pytest.fail("offline verification called network/model/random generation")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(lurebench.detectors, "get_detector", forbidden)
    monkeypatch.setattr(handoff.secrets, "token_bytes", forbidden)
    handoff.convert_handoff(dataset, bundle, response, tmp_path / "predictions.json")
    assert handoff.verify_handoff(dataset, bundle)["matches_replay"]


def test_collision_rejected_before_output_creation(tmp_path, monkeypatch):
    dataset, _, _, _ = fixture(tmp_path)
    monkeypatch.setattr(handoff, "_identity", lambda *a: "a" * 64)
    output = tmp_path / "collision"
    with pytest.raises(ValueError, match="collided"):
        handoff.prepare_handoff(dataset, output, task="fraud", name="m", context="c")
    assert not output.exists()


@pytest.mark.parametrize("relative,schema", [
    ("share/request.json", "request"), ("share/response-template.json", "response"),
    ("private/plan.json", "private-plan"),
])
def test_generated_documents_match_packaged_shape_contract(tmp_path, relative, schema):
    from jsonschema import Draft202012Validator
    _, bundle, response, _ = fixture(tmp_path)
    root = Path(__file__).parents[1]
    definition = json.loads((root / f"spec/label-withheld-{schema}-v1.schema.json").read_bytes())
    Draft202012Validator.check_schema(definition)
    validator = Draft202012Validator(definition)
    validator.validate(json.loads((bundle / relative).read_bytes()))
    if schema == "response":
        validator.validate(json.loads(response.read_bytes()))


@pytest.mark.parametrize("source", ["dataset", "response", "plan", "request", "template"])
def test_symlink_inputs_rejected_before_conversion(tmp_path, source):
    dataset, bundle, response, _ = fixture(tmp_path)
    paths = {"dataset": dataset, "response": response, "plan": bundle / "private/plan.json",
             "request": bundle / "share/request.json", "template": bundle / "share/response-template.json"}
    target = paths[source]
    moved = tmp_path / "real-input"
    target.rename(moved)
    target.symlink_to(moved)
    with pytest.raises(ValueError):
        handoff.convert_handoff(dataset, bundle, response, tmp_path / "none.json")


@pytest.mark.parametrize("raw", [b'{"schema": 1, "schema": 2}', b'{"x": 1e999}',
                                 b'{"x": "\\ud800"}', b'\xff', b'[]'])
def test_strict_json_response_rejects_ambiguity_and_non_utf8(tmp_path, raw):
    dataset, bundle, response, _ = fixture(tmp_path)
    response.write_bytes(raw)
    with pytest.raises(ValueError):
        handoff.convert_handoff(dataset, bundle, response, tmp_path / "none.json")


def test_response_byte_change_binds_a_new_observation_context(tmp_path):
    dataset, bundle, response, _ = fixture(tmp_path)
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    one = handoff.convert_handoff(dataset, bundle, response, first)
    response.write_bytes(response.read_bytes() + b" ")
    two = handoff.convert_handoff(dataset, bundle, response, second)
    assert one["sources"]["response_sha256"] != two["sources"]["response_sha256"]
    assert json.loads(first.read_bytes())["records"] == json.loads(second.read_bytes())["records"]
    assert json.loads(first.read_bytes())["detector"] != json.loads(second.read_bytes())["detector"]


def test_source_change_between_mapping_and_admission_is_rejected(tmp_path, monkeypatch):
    dataset, bundle, response, _ = fixture(tmp_path)
    admit = handoff._admit_bytes
    def changed(path, raw):
        path.write_bytes(path.read_bytes() + b"\n")
        return admit(path, raw)
    monkeypatch.setattr(handoff, "_admit_bytes", changed)
    with pytest.raises(ValueError, match="exact dataset"):
        handoff.convert_handoff(dataset, bundle, response, tmp_path / "none.json")


def test_private_plan_read_is_bounded(tmp_path, monkeypatch):
    dataset, bundle, _, _ = fixture(tmp_path)
    monkeypatch.setattr(handoff, "MAX_PLAN_BYTES", 10)
    with pytest.raises(ValueError, match="bounded size"):
        handoff.verify_handoff(dataset, bundle)


def test_oversized_shared_output_fails_before_creating_directory(tmp_path, monkeypatch):
    from lurebench import predictions
    dataset, _, _, _ = fixture(tmp_path)
    monkeypatch.setattr(predictions, "MAX_PREDICTION_BYTES", 100)
    output = tmp_path / "none"
    with pytest.raises(ValueError, match="byte limit"):
        handoff.prepare_handoff(dataset, output, task="fraud", name="m", context="c")
    assert not output.exists()


@pytest.mark.parametrize("extra", ["unreviewed.json", "share/extra.json", "private/extra.json"])
def test_extra_bundle_files_are_not_silently_ignored(tmp_path, extra):
    dataset, bundle, _, _ = fixture(tmp_path)
    (bundle / extra).write_text("private unexpected material")
    with pytest.raises(ValueError, match="exactly"):
        handoff.verify_handoff(dataset, bundle)


def test_synthetic_demo_reproduces_without_claiming_accuracy(tmp_path):
    from scripts.run_handoff_demo import run
    result = run(tmp_path / "demo")
    assert result["synthetic_only"] and result["model_calls"] == 0
    assert result["roundtrip"] == "reproduced"
    assert result["import_counts"] == {"records": 2, "unique_texts": 2,
                                       "scored_records": 2, "abstained_records": 0}


def test_unicode_and_newlines_are_preserved_without_normalization(tmp_path):
    dataset = tmp_path / "unicode.jsonl"
    text = "Synthetic café e\u0301 \u202eRTL\n第二行\t💡"
    record = Lure("private-标识-é", text, 1, "human", "phishing")
    save_jsonl([record], dataset)
    bundle = tmp_path / "handoff"
    handoff.prepare_handoff(dataset, bundle, task="fraud", name="m", context="c")
    request = json.loads((bundle / "share/request.json").read_bytes())
    assert request["records"][0]["text"] == text
    plan = json.loads((bundle / "private/plan.json").read_bytes())
    material = json.dumps({"profile": handoff.REQUEST_SCHEMA, "id": record.id,
        "text_sha256": hashlib.sha256(text.encode()).hexdigest()}, sort_keys=True,
        separators=(",", ":"), ensure_ascii=False).encode()
    expected = hmac.new(bytes.fromhex(plan["mapping_secret_hex"]), material, "sha256").hexdigest()
    assert request["records"][0]["id"] == expected
    assert handoff.verify_handoff(dataset, bundle)["matches_replay"]


def test_interrupted_new_output_is_not_a_completed_handoff(tmp_path, monkeypatch):
    dataset, _, _, _ = fixture(tmp_path)
    write = handoff._write_new
    def interrupted(path, raw):
        if path.name == "response-template.json":
            raise OSError("synthetic interruption")
        write(path, raw)
    monkeypatch.setattr(handoff, "_write_new", interrupted)
    output = tmp_path / "partial"
    with pytest.raises(OSError):
        handoff.prepare_handoff(dataset, output, task="fraud", name="m", context="c")
    assert not (output / "private/plan.json").exists()
    with pytest.raises(ValueError, match="exactly"):
        handoff.verify_handoff(dataset, output)
