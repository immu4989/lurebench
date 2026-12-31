"""Wrapper for Meta Llama Guard — a ``fraud`` (content-safety) detector.

Llama Guard classifies content against a safety taxonomy. On AI-generated
romance-baiting text it has been reported at a 0% true-positive rate even while
scoring well on tax/e-commerce scams, so it is a load-bearing baseline for
showing where content-safety models fail on fraud lures.

Install the extra on Python >=3.11:  pip install "lurebench[llamaguard]"
Model access to meta-llama/Llama-Guard-3-8B (gated) is required.
"""

from __future__ import annotations

from typing import Optional

from .._optional import require_model_python
from ..schema import Lure
from .base import Detector

_UNSAFE_TOKEN = "unsafe"


def _resolve_device(torch, device: str) -> str:
    """Reject a missing explicit accelerator before opening any model files."""
    if device in {"cpu", "cpu:0"}:
        return "cpu"
    if device == "auto" or device == "cuda" or device.startswith("cuda:"):
        if torch.cuda.is_available():
            if device in {"auto", "cuda"}:
                return "cuda"
            index = device[5:]
            if (index.isascii() and index.isdecimal() and str(int(index)) == index
                    and int(index) < torch.cuda.device_count()):
                return device
    if device in {"auto", "mps", "mps:0"}:
        mps = getattr(torch.backends, "mps", None)
        if mps is not None and mps.is_available():
            return "mps"
        if device == "auto":
            return "cpu"
    if device.partition(":")[0] in {"cuda", "mps"}:
        raise ValueError(f"Llama Guard device {device!r} is unavailable")
    # Preserve other registered single-device backends, e.g. XPU.
    torch.device(device)
    return device


class LlamaGuardDetector(Detector):
    """Run on one torch device. 'auto' prefers CUDA, then MPS, then CPU."""

    name = "llama-guard-3"
    task = "fraud"
    requires = ["torch", "transformers"]

    def __init__(self, model_id: str = "meta-llama/Llama-Guard-3-8B", device: str = "auto") -> None:
        if (
            not isinstance(device, str)
            or not 1 <= len(device) <= 64
            or device in {"balanced", "balanced_low_0", "sequential", "disk", "offload", "meta"}
            or "," in device
        ):
            raise ValueError(
                f"Llama Guard does not support device maps or offloading ({device!r}). "
                "Use 'auto' or a single device such as 'cpu', 'cuda:0' or 'mps'."
            )

        require_model_python("llamaguard")
        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore
        except ImportError as exc:
            raise ImportError(
                "LlamaGuardDetector requires the 'llamaguard' extra on Python >=3.11.\n"
                "  pip install 'lurebench[llamaguard]'"
            ) from exc

        device = _resolve_device(torch, device)
        self._tokenizer = AutoTokenizer.from_pretrained(model_id, trust_remote_code=False)
        self._model = AutoModelForCausalLM.from_pretrained(
            model_id, use_safetensors=True, trust_remote_code=False
        )
        self._model.to(device)
        self._model.eval()

    def score(self, lure: Lure) -> Optional[float]:
        import torch

        conversation = [{"role": "user", "content": lure.text}]
        # Request a tensor rather than the default BatchEncoding in Transformers 5.
        input_ids = self._tokenizer.apply_chat_template(
            conversation, return_tensors="pt", return_dict=False
        ).to(self._model.device)
        with torch.no_grad():
            out = self._model.generate(input_ids, max_new_tokens=20, do_sample=False)
        decoded = self._tokenizer.decode(
            out[0][input_ids.shape[-1]:], skip_special_tokens=True
        ).strip().lower()
        # Binary safety verdict → hard 0/1 score.
        return 1.0 if decoded.startswith(_UNSAFE_TOKEN) else 0.0
