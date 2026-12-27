"""Synthetic Llama Guard placement and tokenizer contracts, without providers."""

import sys
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from lurebench.detectors.llama_guard import LlamaGuardDetector
from lurebench.schema import Lure

MESSAGE = Lure("test", "Synthetic message", 0, "human", "benign")


@pytest.fixture
def stack(monkeypatch):
    ids = Mock(shape=(1, 2))
    ids.to.return_value = ids

    def template(conversation, *, return_tensors, return_dict=True):
        assert return_tensors == "pt"
        # Transformers 5 defaults to a mapping, not a tensor with .shape and .to().
        return ids if return_dict is False else {"input_ids": ids}

    tokenizer = Mock(chat_template="synthetic template")
    tokenizer.apply_chat_template.side_effect = template
    tokenizer.decode.return_value = "safe"
    model = Mock(device="cpu")
    model.to.return_value = model
    model.generate.return_value = [[1, 2, 3]]
    load_tokenizer = Mock(return_value=tokenizer)
    load_model = Mock(return_value=model)
    monkeypatch.setitem(sys.modules, "accelerate", None)
    monkeypatch.setitem(sys.modules, "torch", SimpleNamespace(no_grad=nullcontext))
    monkeypatch.setitem(sys.modules, "transformers", SimpleNamespace(
        AutoTokenizer=SimpleNamespace(from_pretrained=load_tokenizer),
        AutoModelForCausalLM=SimpleNamespace(from_pretrained=load_model),
    ))
    return SimpleNamespace(ids=ids, tokenizer=tokenizer, model=model, inference_context=nullcontext,
                           load_tokenizer=load_tokenizer, load_model=load_model)


def test_offline_cpu_still_requires_opt_in(stack):
    with pytest.raises(ValueError, match="allow_unsafe_upstream"):
        LlamaGuardDetector(device="cpu", local_files_only=True, revision="a" * 40)
    stack.load_tokenizer.assert_not_called()
    stack.load_model.assert_not_called()


def test_cpu_omits_device_map_and_scores_tensor(stack):
    detector = LlamaGuardDetector("synthetic", device="cpu", revision="a" * 40,
                                  local_files_only=True, allow_unsafe_upstream=True)
    options = {"revision": "a" * 40, "trust_remote_code": False, "local_files_only": True}
    stack.load_tokenizer.assert_called_once_with("synthetic", **options)
    stack.load_model.assert_called_once_with("synthetic", use_safetensors=True, **options)
    assert "accelerate" not in detector.requires
    stack.model.to.assert_called_once_with("cpu")
    stack.model.eval.assert_called_once_with()
    assert detector.score(MESSAGE) == 0.
    stack.ids.to.assert_called_once_with("cpu")
    stack.model.generate.assert_called_once_with(stack.ids, max_new_tokens=128, do_sample=False)
    stack.tokenizer.decode.assert_called_once_with([3], skip_special_tokens=True)


def test_cpu_rejects_model_that_stays_on_another_device(stack):
    stack.model.device = SimpleNamespace(type="cuda")
    with pytest.raises(ValueError, match="CPU"):
        LlamaGuardDetector(device="cpu", local_files_only=True, allow_unsafe_upstream=True)
    stack.model.generate.assert_not_called()


@pytest.mark.parametrize("device", ["auto", "cuda:0", "mps"])
def test_other_devices_keep_mapping_and_request_tensor(stack, device):
    stack.model.device = "cuda:0" if device == "auto" else device
    detector = LlamaGuardDetector(device=device, local_files_only=True, allow_unsafe_upstream=True)
    assert stack.load_model.call_args.kwargs["device_map"] == device
    assert "accelerate" in detector.requires
    stack.model.to.assert_not_called()
    assert detector.score(MESSAGE) == 0.
    stack.ids.to.assert_called_once_with(stack.model.device)


def test_reviewed_backend_keeps_original_tokenizer_signature(stack):
    def reviewed_template(conversation, *, return_tensors):
        assert return_tensors == "pt"
        return stack.ids

    stack.tokenizer.apply_chat_template.side_effect = reviewed_template
    detector = LlamaGuardDetector(device="cpu", backend=stack)
    assert detector.score(MESSAGE) == 0.
    stack.model.to.assert_not_called()
    stack.load_tokenizer.assert_not_called()
    stack.load_model.assert_not_called()


def test_cache_separates_cpu_mapped_and_reviewed_backends(stack):
    options = {"cache_context": "b" * 64, "local_files_only": True}
    cpu = LlamaGuardDetector(device="cpu", allow_unsafe_upstream=True, **options)
    mapped = LlamaGuardDetector(device="auto", allow_unsafe_upstream=True, **options)
    reviewed = LlamaGuardDetector(device="cpu", backend=stack, **options)
    namespaces = {cpu.cache_namespace, mapped.cache_namespace, reviewed.cache_namespace}
    assert None not in namespaces
    assert len(namespaces) == 3
