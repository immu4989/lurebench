"""Optional interoperability checks against pinned Inspect, with no provider calls."""
import importlib.util
import json
from pathlib import Path

import pytest

from lurebench.inspect_bridge import INSPECT_VERSION, convert_inspect_predictions
from lurebench.schema import load_jsonl

REFERENCE_AVAILABLE = importlib.util.find_spec("inspect_ai") is not None
pytestmark = pytest.mark.skipif(not REFERENCE_AVAILABLE, reason="optional pinned Inspect reference SDK")
FIXTURE = Path(__file__).parent / "fixtures/inspect"


def _reference():
    import inspect_ai
    assert inspect_ai.__version__ == INSPECT_VERSION, "use the pinned reference SDK"
    return inspect_ai


def test_fixture_is_read_by_the_reference_sdk():
    _reference()
    from inspect_ai.log import read_eval_log
    log = read_eval_log(str(FIXTURE / "probabilities.json"))
    assert log.status == "success"
    assert len(log.samples) == log.results.completed_samples == 2
    assert [sample.scores["fraud_probability"].value for sample in log.samples] == [0.8, 0.2]
    assert log.eval.metadata["lurebench"]["score_semantics"] == "positive_class_probability"


def test_fixture_generator_reproduces_exact_bytes(tmp_path):
    _reference()
    script = Path(__file__).parents[1] / "scripts/build_inspect_fixture.py"
    spec = importlib.util.spec_from_file_location("build_inspect_fixture", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.build(tmp_path)
    for filename in ("messages.jsonl", "probabilities.json"):
        assert (tmp_path / filename).read_bytes() == (FIXTURE / filename).read_bytes()


def test_real_inspect_offline_run_converts_without_task_or_provider_reexecution(tmp_path, monkeypatch):
    import socket

    inspect_ai = _reference()
    from inspect_ai import Task
    from inspect_ai._util import appdirs
    from inspect_ai.dataset import Sample
    from inspect_ai.scorer import Score, mean, scorer
    from inspect_ai.solver import solver

    # Keep reference-engine state inside this test; never modify user SDK state.
    monkeypatch.setattr(appdirs, "user_data_path", lambda package: tmp_path / "sdk-data")
    monkeypatch.setattr(appdirs, "user_cache_path", lambda package: tmp_path / "sdk-cache")

    def no_network(*args, **kwargs):
        raise AssertionError("the reference trial must remain offline")
    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket.socket, "connect_ex", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)

    records = load_jsonl(FIXTURE / "messages.jsonl")
    declaration = json.loads((FIXTURE / "probabilities.json").read_bytes())["eval"]["metadata"]

    @solver
    def no_model():
        async def solve(state, generate):
            state.completed = True
            return state
        return solve

    @scorer(metrics=[mean()])
    def fraud_probability():
        async def score(state, target):
            return Score(value=state.metadata["synthetic_probability"])
        return score

    task = Task(
        dataset=[Sample(id=r.id, input=r.text, target=str(r.label),
                        metadata={"synthetic_probability": value})
                 for r, value in zip(records, (0.8, 0.2), strict=True)],
        solver=no_model(), scorer=fraud_probability(), metadata=declaration,
    )
    # Only the mock provider is selected, and the solver never calls generate().
    logs = inspect_ai.eval(
        task, model="mockllm/model", epochs=1, retry_on_error=0,
        log_format="json", log_dir=str(tmp_path / "logs"), display="none",
    )
    assert len(logs) == 1 and logs[0].status == "success"
    log_path = Path(logs[0].location)
    assert log_path.is_file()
    assert not logs[0].stats.model_usage

    def forbidden(*args, **kwargs):
        raise AssertionError("conversion must not invoke Inspect")
    monkeypatch.setattr(inspect_ai, "eval", forbidden)
    output = tmp_path / "predictions.json"
    result = convert_inspect_predictions(FIXTURE / "messages.jsonl", log_path, output)
    assert result["records"] == 2
    assert [r["score"] for r in json.loads(output.read_bytes())["records"]] == [0.8, 0.2]
