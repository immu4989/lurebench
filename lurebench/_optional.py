"""Runtime counterpart of the Python markers on the Hub and model extras."""

from sys import version_info


class UnsupportedExtraPython(ImportError):
    """The selected extra is deliberately unavailable on this interpreter."""


def require_model_python(extra: str) -> None:
    # Installers can silently skip a marker-gated extra on 3.10. Fail before
    # importing an older, previously installed stack or contacting a provider.
    if version_info < (3, 11):
        raise UnsupportedExtraPython(
            f"lurebench[{extra}] requires Python >=3.11. In a new environment, "
            f"run: pip install 'lurebench[{extra}]'"
        )
