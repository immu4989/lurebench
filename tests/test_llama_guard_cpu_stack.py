"""Opt-in, offline CPU integration test using only locally created synthetic weights."""

import importlib.util
import os
import socket
import sys

import pytest

from lurebench.detectors.llama_guard import LlamaGuardDetector
from lurebench.schema import Lure


@pytest.mark.skipif(
    os.getenv("LUREBENCH_TEST_GUARD_CPU") != "1",
    reason="requires the isolated llamaguard extra",
)
@pytest.mark.parametrize("device", ["cpu", "cpu:0"])
def test_synthetic_local_generation_without_accelerate(tmp_path, monkeypatch, device):
    """Exercise real tokenizer, safetensors reload, CPU placement and generation."""
    def no_network(*args, **kwargs):
        pytest.fail("synthetic CPU evaluation must stay offline")

    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("HF_HOME", str(tmp_path / "hub"))
    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    assert importlib.util.find_spec("accelerate") is None
    import torch
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from transformers import (
        LlamaConfig,
        LlamaForCausalLM,
        PreTrainedTokenizerFast,
    )

    vocab = {
        "[UNK]": 0, "[EOS]": 1, "[PAD]": 2, "note": 3,
        "safe": 4, "flag": 5, "unsafe": 6,
    }
    tokenizer = PreTrainedTokenizerFast(
        tokenizer_object=Tokenizer(WordLevel(vocab, unk_token="[UNK]")),
        unk_token="[UNK]", eos_token="[EOS]", pad_token="[PAD]",
        chat_template="{{ messages[0]['content'] }}",
    )
    config = LlamaConfig(
        vocab_size=len(vocab), hidden_size=8, intermediate_size=16,
        num_hidden_layers=1, num_attention_heads=1, num_key_value_heads=1,
        max_position_embeddings=256, bos_token_id=None, eos_token_id=1,
        pad_token_id=2, tie_word_embeddings=False,
    )
    with torch.random.fork_rng(devices=[]), torch.no_grad():
        model = LlamaForCausalLM(config)
        # Known paths: note -> safe -> EOS and flag -> unsafe -> EOS. Test adapter
        # interoperability only; no classifier accuracy is inferred.
        for parameter in model.parameters():
            parameter.zero_()
        model.model.norm.weight.fill_(1)
        model.get_input_embeddings().weight[3, 0] = 1
        model.get_input_embeddings().weight[4, 1] = 1
        model.get_output_embeddings().weight[4, 0] = 1
        model.get_output_embeddings().weight[1, 1] = 1
        model.get_input_embeddings().weight[5, 2] = 1
        model.get_input_embeddings().weight[6, 1] = 1
        model.get_output_embeddings().weight[6, 2] = 1
    folder = tmp_path / "synthetic"
    tokenizer.save_pretrained(folder)
    model.save_pretrained(folder)
    assert list(folder.glob("*.safetensors"))
    detector = LlamaGuardDetector(model_id=str(folder), device=device)
    assert detector._model.device.type == "cpu"
    assert detector.score(Lure("id", "note", 0, "human", "benign")) == 0.0
    assert detector.score(Lure("id2", "flag", 1, "human", "phishing")) == 1.0
    assert not any(name.split(".")[0] == "accelerate" for name in sys.modules)
