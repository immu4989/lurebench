"""The external trial grid must not leak retained labels or lose nonresponses."""
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path

import pytest

from lurebench import trial_handoff as handoff
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, load_jsonl, save_jsonl
from lurebench.trial_comparison import compare_trials
from lurebench.trials import evaluate_trials, prepare_trials


def fixture(tmp_path, *, task="fraud", duplicate=False):
    dataset = tmp_path / "private.jsonl"
    save_jsonl([Lure(f"PRIVATE-ID-{i}", "Synthetic same text" if duplicate else f"Synthetic text {i}", i % 2,
                    "human" if i % 2 else "ai", "benign" if not i % 2 else "phishing",
                    meta={"owner": "PRIVATE-OWNER", "family_id": f"PRIVATE-FAMILY-{i}"}) for i in range(2)], dataset)
    study = tmp_path / "study"
    prepare_trials(dataset, study, task=task, name="approved-model", context="reviewed-v1", trials=3, threshold=.7)
    bundle = tmp_path / "handoff"
    summary = handoff.prepare_trial_handoff(dataset, study / "plan.json", bundle)
    value = json.loads((bundle / "share/response-template.json").read_bytes())
    for index, row in enumerate(value["outcomes"]):
        status = ("scored", "error", "pending", "abstained", "scored", "scored")[index]
        row.update(status=status, score=.8 if status == "scored" else None,
                   error_code="timeout" if status == "error" else None)
    value["outcomes"].reverse()
    response = tmp_path / "returned.json"
    response.write_bytes(_json_bytes(value))
    return dataset, study / "plan.json", bundle, response, summary


def test_share_fields_and_independent_hmac_reference(tmp_path):
    dataset, plan, bundle, _, summary = fixture(tmp_path)
    private = json.loads((bundle / "private/plan.json").read_bytes())
    request_raw = (bundle / "share/request.json").read_bytes()
    request = json.loads(request_raw)
    template = json.loads((bundle / "share/response-template.json").read_bytes())
    assert set(request) == {"schema", "task", "positive_class", "score_semantics", "detector", "trials", "records"}
    assert all(set(row) == {"id", "text"} for row in request["records"])
    assert set(template) == {"schema", "task", "positive_class", "score_semantics", "detector", "trials",
                             "request_sha256", "outcomes"}
    expected = []
    for record in load_jsonl(dataset):
        material = {"profile": handoff.REQUEST_SCHEMA, "id": record.id,
                    "text_sha256": hashlib.sha256(record.text.encode()).hexdigest(),
                    "trial_plan_sha256": hashlib.sha256(plan.read_bytes()).hexdigest()}
        raw = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        expected.append(hmac.new(bytes.fromhex(private["mapping_secret_hex"]), raw, "sha256").hexdigest())
    assert [row["id"] for row in request["records"]] == sorted(expected)
    assert {row["text"] for row in request["records"]} == {row.text for row in load_jsonl(dataset)}
    share_raw = request_raw + (bundle / "share/response-template.json").read_bytes()
    for sensitive in ("PRIVATE-ID", "PRIVATE-OWNER", "PRIVATE-FAMILY", "threshold", "dataset_sha256",
                      "trial_plan_sha256", private["mapping_secret_hex"]):
        assert sensitive.encode() not in share_raw
    assert private["mapping_secret_hex"] not in json.dumps(summary)
    assert "Synthetic text" not in json.dumps(summary)
    other = tmp_path / "other"
    handoff.prepare_trial_handoff(dataset, plan, other)
    assert request_raw != (other / "share/request.json").read_bytes()


@pytest.mark.parametrize("task", ["fraud", "provenance"])
@pytest.mark.parametrize("duplicate", [False, True])
def test_rejoins_every_coordinate_and_feeds_existing_evaluator_and_comparison(tmp_path, task, duplicate):
    dataset, plan, bundle, response, _ = fixture(tmp_path, task=task, duplicate=duplicate)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in [dataset, plan, response, *bundle.rglob("*.json")]}
    assert handoff.verify_trial_handoff(dataset, plan, bundle)["matches_replay"]
    output = tmp_path / "converted"
    receipt = handoff.convert_trial_handoff(dataset, plan, bundle, response, output)
    assert receipt["state"] == "incomplete"
    assert receipt["counts"] == {"scored": 3, "error": 1, "pending": 1, "abstained": 1}
    assert set(receipt["sources"]) == {"dataset_sha256", "trial_plan_sha256", "private_plan_sha256",
                                       "request_sha256", "template_sha256", "response_sha256"}
    assert handoff.verify_trial_handoff_outcomes(dataset, plan, bundle, response, output)["matches_replay"]
    report = evaluate_trials(dataset, plan, output / "outcomes.json")
    assert report["state"] == "incomplete"
    assert report["attempts"]["outcomes"] == receipt["counts"]
    comparison = compare_trials(dataset, plan, output / "outcomes.json", plan, output / "outcomes.json", count_changes=True)
    assert comparison["state"] == "incomplete"
    rows = json.loads((output / "outcomes.json").read_bytes())["outcomes"]
    assert [(row["id"], row["trial"]) for row in rows] == [(f"PRIVATE-ID-{i}", trial) for i in range(2) for trial in (1, 2, 3)]
    assert before == {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before}
    assert "PRIVATE-ID" not in json.dumps(receipt) and "Synthetic text" not in json.dumps(receipt)
    assert report["task"] == task
    if os.name == "posix":
        for directory in (bundle, bundle / "private", bundle / "share", output):
            assert directory.stat().st_mode & 0o777 == 0o700
        for path in [*bundle.rglob("*.json"), *output.rglob("*.json")]:
            assert path.stat().st_mode & 0o777 == 0o600


MUTATIONS = [
    lambda v: v.update(schema="lurebench-label-withheld-response-v1"),
    lambda v: v.update(task="provenance"), lambda v: v.update(positive_class="benign"),
    lambda v: v.update(score_semantics="correctness"), lambda v: v.update(trials=True),
    lambda v: v.update(trials=2), lambda v: v.update(request_sha256="0" * 64),
    lambda v: v["detector"].update(context="other"), lambda v: v.update(extra="PRIVATE"),
    lambda v: v.update(outcomes={}), lambda v: v["outcomes"].pop(),
    lambda v: v["outcomes"].append(copy.deepcopy(v["outcomes"][0])),
    lambda v: v["outcomes"].__setitem__(1, copy.deepcopy(v["outcomes"][0])),
    lambda v: v["outcomes"][0].update(id="PRIVATE-ID-0"),
    lambda v: v["outcomes"][0].update(id=[]), lambda v: v["outcomes"][0].update(text_sha256="0" * 64),
    lambda v: v["outcomes"][0].update(trial=True), lambda v: v["outcomes"][0].update(trial=0),
    lambda v: v["outcomes"][0].update(trial=4), lambda v: v["outcomes"][0].update(trial=1.0),
    lambda v: v["outcomes"][0].update(score=True), lambda v: v["outcomes"][0].update(score=1.1),
    lambda v: v["outcomes"][0].update(score=None), lambda v: v["outcomes"][0].update(score=".8"),
    lambda v: v["outcomes"][0].update(status="error", score=None, error_code="SECRET diagnostic"),
    lambda v: v["outcomes"][0].update(status="error", score=None, error_code=None),
    lambda v: v["outcomes"][0].update(status="abstained", score=None, error_code="timeout"),
    lambda v: v["outcomes"][0].update(status="pending"),
    lambda v: v["outcomes"][0].update(status="unknown"),
    lambda v: v["outcomes"][0].update(diagnostic="PRIVATE"),
]


@pytest.mark.parametrize("mutate", MUTATIONS)
def test_malformed_or_incomplete_responses_reject_before_output(tmp_path, mutate):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    value = json.loads(response.read_bytes())
    mutate(value)
    response.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("raw", [b'{"x":0,"x":1}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":"\\ud800"}', b'[]', b'\xff'])
def test_response_json_is_strict(tmp_path, raw):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    response.write_bytes(raw)
    with pytest.raises(ValueError):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, tmp_path / "absent")


@pytest.mark.parametrize("which", ["request.json", "response-template.json"])
def test_changed_retained_share_fails_read_only_verification_and_conversion(tmp_path, which):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    target = bundle / "share" / which
    target.write_bytes(target.read_bytes() + b" ")
    before = target.read_bytes(), target.stat().st_mtime_ns
    assert not handoff.verify_trial_handoff(dataset, plan, bundle)["matches_replay"]
    assert before == (target.read_bytes(), target.stat().st_mtime_ns)
    with pytest.raises(ValueError, match="share changed"):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, tmp_path / "absent")


@pytest.mark.parametrize("target", ["dataset", "plan"])
def test_original_source_bytes_are_bound_even_when_semantics_unchanged(tmp_path, target):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    path = dataset if target == "dataset" else plan
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, tmp_path / "absent")


def test_plan_bound_pseudonyms_and_cross_handoff_response_rejection(tmp_path, monkeypatch):
    monkeypatch.setattr(handoff.secrets, "token_bytes", lambda count: b"a" * count)
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    changed = tmp_path / "changed"
    prepare_trials(dataset, changed, task="fraud", name="approved-model", context="reviewed-v2", trials=3, threshold=.7)
    second = tmp_path / "second"
    handoff.prepare_trial_handoff(dataset, changed / "plan.json", second)
    before = json.loads((bundle / "share/request.json").read_bytes())
    after = json.loads((second / "share/request.json").read_bytes())
    assert {r["id"] for r in before["records"]}.isdisjoint(r["id"] for r in after["records"])
    with pytest.raises(ValueError):
        handoff.convert_trial_handoff(dataset, changed / "plan.json", second, response, tmp_path / "absent")


def test_response_permutation_preserves_outcomes_but_not_raw_evidence_binding(tmp_path):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    first, second = tmp_path / "first", tmp_path / "second"
    initial = handoff.convert_trial_handoff(dataset, plan, bundle, response, first)
    value = json.loads(response.read_bytes())
    value["outcomes"].reverse()
    response.write_bytes(_json_bytes(value))
    revised = handoff.convert_trial_handoff(dataset, plan, bundle, response, second)
    assert (first / "outcomes.json").read_bytes() == (second / "outcomes.json").read_bytes()
    assert initial["sources"]["response_sha256"] != revised["sources"]["response_sha256"]
    assert not handoff.verify_trial_handoff_outcomes(dataset, plan, bundle, response, first)["matches_replay"]


@pytest.mark.parametrize("which", ["outcomes.json", "conversion.json"])
def test_converted_bundle_requires_exact_read_only_replay(tmp_path, which):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    converted = tmp_path / "converted"
    handoff.convert_trial_handoff(dataset, plan, bundle, response, converted)
    target = converted / which
    target.write_bytes(target.read_bytes() + b" ")
    before = target.read_bytes(), target.stat().st_mtime_ns
    assert not handoff.verify_trial_handoff_outcomes(dataset, plan, bundle, response, converted)["matches_replay"]
    assert before == (target.read_bytes(), target.stat().st_mtime_ns)
    with pytest.raises(FileExistsError):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, converted)


def test_secret_permissions_and_nested_output_protection(tmp_path):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    with pytest.raises(ValueError, match="outside"):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, bundle / "share/new")
    assert handoff.verify_trial_handoff(dataset, plan, bundle)["matches_replay"]
    with pytest.raises(FileExistsError):
        handoff.prepare_trial_handoff(dataset, plan, bundle)
    if os.name == "posix":
        (bundle / "private/plan.json").chmod(0o644)
        with pytest.raises(ValueError):
            handoff.verify_trial_handoff(dataset, plan, bundle)


@pytest.mark.parametrize("index", [0, 1, 3])
def test_symlink_sources_reject(tmp_path, index):
    args = list(fixture(tmp_path)[:4])
    link = tmp_path / "link"
    link.symlink_to(args[index])
    args[index] = link
    with pytest.raises((ValueError, OSError)):
        handoff.convert_trial_handoff(*args, tmp_path / "absent")


@pytest.mark.parametrize("limit", ["MAX_DATASET_BYTES", "MAX_PLAN_BYTES", "MAX_PRIVATE_BYTES", "MAX_SHARED_BYTES"])
def test_prepare_work_limits_before_creation(tmp_path, monkeypatch, limit):
    dataset, plan, _, _, _ = fixture(tmp_path)
    monkeypatch.setattr(handoff, limit, 1)
    with pytest.raises(ValueError):
        handoff.prepare_trial_handoff(dataset, plan, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_schema_shapes_for_both_tasks(tmp_path):
    from jsonschema import Draft202012Validator
    dataset, plan, bundle, response, _ = fixture(tmp_path, task="provenance")
    root = Path(__file__).parents[1] / "spec"
    for kind, path in (("request", bundle / "share/request.json"), ("response", response),
                       ("response", bundle / "share/response-template.json"), ("private-plan", bundle / "private/plan.json")):
        schema = json.loads((root / f"trial-handoff-{kind}-v1.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(json.loads(path.read_bytes()))
    assert json.loads((bundle / "share/request.json").read_bytes())["positive_class"] == "ai_authored"


def test_cli_exit_states_and_private_error_messages(tmp_path, capsys):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    args = ["--dataset", str(dataset), "--plan", str(plan)]
    assert main(["prepare-trial-handoff", *args, "--out", str(tmp_path / "cli-handoff")]) == 0
    args += ["--handoff", str(bundle)]
    assert main(["verify-trial-handoff", *args]) == 0
    args += ["--response", str(response)]
    for index, (status, expected_state, expected_exit) in enumerate([
        ("pending", "incomplete", 1), ("error", "completed_with_errors", 1),
        ("abstained", "completed", 0), ("scored", "completed", 0),
    ]):
        value = json.loads(response.read_bytes())
        for row in value["outcomes"]:
            row.update(status=status, score=.8 if status == "scored" else None,
                       error_code="other" if status == "error" else None)
        response.write_bytes(_json_bytes(value))
        out = tmp_path / f"converted-{index}"
        capsys.readouterr()
        assert main(["convert-trial-handoff", *args, "--out", str(out)]) == expected_exit
        assert json.loads(capsys.readouterr().out)["state"] == expected_state
        assert main(["verify-trial-handoff-outcomes", *args, "--bundle", str(out)]) == 0
    response.write_text('{"PRIVATE-SECRET":0,"PRIVATE-SECRET":1}')
    assert main(["convert-trial-handoff", *args, "--out", str(tmp_path / "absent")]) == 2
    error = capsys.readouterr().err
    assert "PRIVATE-SECRET" not in error and str(tmp_path) not in error


@pytest.mark.parametrize("field,value", [("mapping_secret_hex", "bad"), ("dataset_sha256", "0" * 64),
    ("trial_plan_sha256", "0" * 64), ("request_sha256", "0" * 64), ("template_sha256", "0" * 64),
    ("schema", "unsupported")])
def test_private_plan_corruption_cannot_reconstruct(tmp_path, field, value):
    dataset, plan, bundle, _, _ = fixture(tmp_path)
    path = bundle / "private/plan.json"
    private = json.loads(path.read_bytes())
    private[field] = value
    path.write_bytes(_json_bytes(private))
    with pytest.raises(ValueError):
        handoff.verify_trial_handoff(dataset, plan, bundle)


@pytest.mark.parametrize("name", ["private/plan.json", "share/request.json", "share/response-template.json"])
def test_shared_or_private_symlink_cannot_enter_replay(tmp_path, name):
    dataset, plan, bundle, _, _ = fixture(tmp_path)
    path = bundle / name
    saved = tmp_path / "saved"
    path.rename(saved)
    path.symlink_to(saved)
    with pytest.raises(ValueError):
        handoff.verify_trial_handoff(dataset, plan, bundle)


def test_input_changes_during_conversion_leave_no_output(tmp_path, monkeypatch):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    original, calls = handoff._capture, 0
    def capture(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            response.write_bytes(response.read_bytes() + b" ")
        return original(*args, **kwargs)
    monkeypatch.setattr(handoff, "_capture", capture)
    with pytest.raises(ValueError, match="changed"):
        handoff.convert_trial_handoff(dataset, plan, bundle, response, tmp_path / "absent")
    assert not (tmp_path / "absent").exists()


def test_output_changes_during_verification_are_not_silently_matched(tmp_path, monkeypatch):
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    output = tmp_path / "converted"
    handoff.convert_trial_handoff(dataset, plan, bundle, response, output)
    original = handoff._converted
    def converted(*args):
        result = original(*args)
        (output / "conversion.json").write_bytes(b"{}")
        return result
    monkeypatch.setattr(handoff, "_converted", converted)
    with pytest.raises(ValueError, match="changed"):
        handoff.verify_trial_handoff_outcomes(dataset, plan, bundle, response, output)
    assert (output / "conversion.json").read_bytes() == b"{}"


def test_collision_and_partial_write_never_produce_valid_handoff(tmp_path, monkeypatch):
    dataset, plan, _, _, _ = fixture(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(handoff, "_identity", lambda *args: "0" * 64)
        with pytest.raises(ValueError, match="collided"):
            handoff.prepare_trial_handoff(dataset, plan, tmp_path / "absent")
        assert not (tmp_path / "absent").exists()
    original = handoff._write_new
    def fail(path, raw):
        if path.name == "response-template.json":
            raise OSError("synthetic write failure")
        return original(path, raw)
    monkeypatch.setattr(handoff, "_write_new", fail)
    with pytest.raises(OSError):
        handoff.prepare_trial_handoff(dataset, plan, tmp_path / "partial")
    assert not (tmp_path / "partial/private/plan.json").exists()
    with pytest.raises(ValueError):
        handoff.verify_trial_handoff(dataset, plan, tmp_path / "partial")


def test_no_provider_imports_or_network(tmp_path, monkeypatch):
    import builtins
    import socket
    original = builtins.__import__
    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "inspect_ai", "openai", "anthropic"}:
            pytest.fail("trial handoff imported a model framework")
        return original(name, *args, **kwargs)
    def forbidden(*args, **kwargs):
        pytest.fail("trial handoff attempted network access")
    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    dataset, plan, bundle, response, _ = fixture(tmp_path)
    output = tmp_path / "converted"
    handoff.convert_trial_handoff(dataset, plan, bundle, response, output)
    assert handoff.verify_trial_handoff_outcomes(dataset, plan, bundle, response, output)["matches_replay"]


def test_real_demo_preserves_pending_and_errors_without_overwrite(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("trial_handoff_demo",
        Path(__file__).parents[1] / "scripts/run_trial_handoff_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "demo"
    result = module.run(output)
    assert result["synthetic"] and result["model_calls"] == 0 and result["matches_replay"]
    assert result["state"] == "incomplete"
    assert result["counts"] == {"scored": 3, "error": 1, "pending": 1, "abstained": 1}
    before = (output / "demo.json").read_bytes()
    with pytest.raises(FileExistsError):
        module.run(output)
    assert (output / "demo.json").read_bytes() == before


def shared(tmp_path):
    _, _, bundle, _, _ = fixture(tmp_path)
    return ((bundle / "share/request.json").read_bytes(), (bundle / "share/response-template.json").read_bytes())


def test_recipient_can_admit_without_labels_or_private_files(tmp_path):
    request_raw, template_raw = shared(tmp_path)
    request, template = handoff.admit_trial_handoff_request(request_raw, template_raw)
    assert request["trials"] == 3 and len(template["outcomes"]) == 6
    template["outcomes"][0]["status"] = "changed"
    assert handoff.admit_trial_handoff_request(request_raw, template_raw)[1]["outcomes"][0]["status"] == "pending"


@pytest.mark.parametrize("mutate", [
    lambda v: v.update(schema="unknown"), lambda v: v.update(task="other"),
    lambda v: v.update(positive_class="ai_authored"), lambda v: v.update(score_semantics="correctness"),
    lambda v: v.update(trials=True), lambda v: v.update(trials=1), lambda v: v.update(trials=101),
    lambda v: v.update(records=[]), lambda v: v["records"].append(copy.deepcopy(v["records"][0])),
    lambda v: v["records"][0].update(id="original-id"), lambda v: v["records"][0].update(id=[]),
    lambda v: v["records"][0].update(text="  "), lambda v: v["records"][0].update(text=None),
    lambda v: v["records"][0].update(label=1), lambda v: v["detector"].update(context=""),
    lambda v: v.update(private="secret"),
])
def test_recipient_request_admission_is_strict(tmp_path, mutate):
    request_raw, template_raw = shared(tmp_path)
    value = json.loads(request_raw)
    mutate(value)
    with pytest.raises(ValueError):
        handoff.admit_trial_handoff_request(_json_bytes(value), template_raw)


@pytest.mark.parametrize("mutate", [
    lambda v: v.update(request_sha256="0" * 64), lambda v: v.update(trials=True),
    lambda v: v.update(outcomes=[]), lambda v: v["outcomes"].pop(),
    lambda v: v["outcomes"].__setitem__(1, copy.deepcopy(v["outcomes"][0])),
    lambda v: v["outcomes"][0].update(id="0" * 64), lambda v: v["outcomes"][0].update(id=[]),
    lambda v: v["outcomes"][0].update(trial=True), lambda v: v["outcomes"][0].update(trial=4),
    lambda v: v["outcomes"][0].update(text_sha256="0" * 64),
    lambda v: v["outcomes"][0].update(status="scored", score=.5),
    lambda v: v["outcomes"][0].update(error_code="other"), lambda v: v["outcomes"][0].update(score=False),
])
def test_recipient_template_requires_complete_untouched_pending_grid(tmp_path, mutate):
    request_raw, template_raw = shared(tmp_path)
    template = json.loads(template_raw)
    mutate(template)
    with pytest.raises(ValueError):
        handoff.admit_trial_handoff_request(request_raw, _json_bytes(template))


@pytest.mark.parametrize("raw", [b'{}', b'{"a":0,"a":1}', b'{"x":NaN}', b'\xff', b'', "not bytes"])
def test_recipient_rejects_bad_bytes_on_either_side(tmp_path, raw):
    request, template = shared(tmp_path)
    for pair in ((raw, template), (request, raw)):
        with pytest.raises(ValueError):
            handoff.admit_trial_handoff_request(*pair)
