"""Offline Llama Guard placement and scoring; neither framework is required."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from lurebench import _optional
from lurebench.detectors.llama_guard import LlamaGuardDetector
from lurebench.schema import Lure


@pytest.fixture
def frameworks(monkeypatch):
    monkeypatch.setattr(_optional, "version_info", (3, 11))
    torch = Mock()
    torch.cuda.is_available.return_value = False
    torch.cuda.device_count.return_value = 2
    torch.backends.mps.is_available.return_value = False
    torch.no_grad = MagicMock()
    transformers = Mock()
    monkeypatch.setitem(sys.modules, "torch", torch)
    monkeypatch.setitem(sys.modules, "transformers", transformers)
    monkeypatch.setitem(sys.modules, "accelerate", None)

    load_tokenizer = transformers.AutoTokenizer.from_pretrained
    load_model = transformers.AutoModelForCausalLM.from_pretrained
    model = load_model.return_value

    def move(device):
        model.device = device
        return model

    model.to.side_effect = move
    return SimpleNamespace(
        torch=torch,
        load_tokenizer=load_tokenizer,
        load_model=load_model,
        tokenizer=load_tokenizer.return_value,
        model=model,
    )


def test_default_load_is_safe_without_accelerate(frameworks):
    assert LlamaGuardDetector.requires == ["torch", "transformers"]
    LlamaGuardDetector()
    model_id = "meta-llama/Llama-Guard-3-8B"
    frameworks.load_tokenizer.assert_called_once_with(model_id, trust_remote_code=False)
    frameworks.load_model.assert_called_once_with(
        model_id, use_safetensors=True, trust_remote_code=False
    )


@pytest.mark.parametrize(
    "device,cuda,mps,expected",
    [
        ("auto", False, False, "cpu"),
        ("auto", True, True, "cuda"),
        ("auto", False, True, "mps"),
        ("cpu", True, True, "cpu"),
        ("cpu:0", True, True, "cpu"),
        ("mps:0", True, True, "mps"),
        ("cuda:1", True, False, "cuda:1"),
        ("mps", True, True, "mps"),
        ("xpu:0", False, False, "xpu:0"),
    ],
)
def test_single_device_placement(frameworks, device, cuda, mps, expected):
    frameworks.torch.cuda.is_available.return_value = cuda
    frameworks.torch.backends.mps.is_available.return_value = mps
    LlamaGuardDetector(device=device)
    frameworks.model.to.assert_called_once_with(expected)
    frameworks.model.eval.assert_called_once_with()


@pytest.mark.parametrize("device", ["cuda", "cuda:0", "cuda:2", "mps", "mps:0", "mps:1"])
def test_unavailable_device_fails_before_any_model_access(frameworks, device):
    frameworks.torch.cuda.is_available.return_value = device == "cuda:2"
    frameworks.torch.backends.mps.is_available.return_value = device == "mps:1"
    with pytest.raises(ValueError, match="unavailable"):
        LlamaGuardDetector(device=device)
    frameworks.load_tokenizer.assert_not_called()
    frameworks.load_model.assert_not_called()


@pytest.mark.parametrize(
    "device",
    ["balanced", "balanced_low_0", "sequential", "disk", "offload", "cuda:0,cuda:1", {"": "cpu"}],
)
def test_device_maps_fail_before_loading(frameworks, device):
    with pytest.raises(ValueError, match="single device.*cpu"):
        LlamaGuardDetector(device=device)
    frameworks.load_tokenizer.assert_not_called()
    frameworks.load_model.assert_not_called()


@pytest.mark.parametrize(
    "verdict,expected", [(" \nUnSaFe\nS1", 1.0), ("safe", 0.0), ("not unsafe", 0.0), ("", 0.0)]
)
def test_score_uses_only_generated_tokens(frameworks, verdict, expected):
    frameworks.torch.cuda.is_available.return_value = True
    detector = LlamaGuardDetector(model_id="local/test", device="cuda:1")
    frameworks.load_tokenizer.assert_called_once_with("local/test", trust_remote_code=False)
    frameworks.load_model.assert_called_once_with(
        "local/test", use_safetensors=True, trust_remote_code=False
    )
    lure = Lure(id="test", text="Test message", label=0, source="human", typology="benign")
    tokenizer = frameworks.tokenizer
    prompt = tokenizer.apply_chat_template.return_value
    input_ids = prompt.to.return_value
    input_ids.shape = (1, 3)
    tokenizer.decode.return_value = verdict
    guard = frameworks.torch.no_grad.return_value

    def generate(ids, *, max_new_tokens, do_sample):
        guard.__enter__.assert_called_once_with()
        guard.__exit__.assert_not_called()
        assert ids is input_ids
        assert max_new_tokens == 20
        assert do_sample is False
        return [[1, 2, 3, 4, 5]]

    frameworks.model.generate.side_effect = generate
    assert detector.score(lure) == expected
    tokenizer.apply_chat_template.assert_called_once_with(
        [{"role": "user", "content": lure.text}], return_tensors="pt", return_dict=False
    )
    prompt.to.assert_called_once_with("cuda:1")
    tokenizer.decode.assert_called_once_with([4, 5], skip_special_tokens=True)


@pytest.mark.parametrize("missing", ["torch", "transformers"])
def test_missing_framework_points_to_extra(monkeypatch, missing):
    monkeypatch.setattr(_optional, "version_info", (3, 11))
    monkeypatch.setitem(sys.modules, "torch", Mock())
    monkeypatch.setitem(sys.modules, missing, None)
    with pytest.raises(ImportError, match=r"Python >=3\.11") as error:
        LlamaGuardDetector()
    assert "pip install 'lurebench[llamaguard]'" in str(error.value)
