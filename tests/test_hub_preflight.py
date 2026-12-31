"""Local-only checks: invalid optional installations must not clobber a dataset."""

import sys
from pathlib import Path
from types import SimpleNamespace

from lurebench import cli

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "samples" / "lures.jsonl"


def _publish(out, *extra):
    return cli.main(["publish", "-s", f"test={SAMPLE}", "-r", "test/local", "-o", str(out), *extra])


def test_missing_client_preserves_previous_output(tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)
    old = tmp_path / "test.jsonl"
    old.write_bytes(b"keep")
    assert _publish(tmp_path, "--push") == 1
    assert list(tmp_path.iterdir()) == [old]
    assert old.read_bytes() == b"keep"
    out, err = capsys.readouterr()
    assert not out and "lurebench[hub]" in err


def test_offline_assembly_does_not_need_client(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)
    assert _publish(tmp_path) == 0
    assert (tmp_path / "test.jsonl").read_bytes() == SAMPLE.read_bytes()


def test_client_present_still_assembles_before_private_push(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setitem(sys.modules, "huggingface_hub", SimpleNamespace(HfApi=object))

    from lurebench import _optional

    monkeypatch.setattr(_optional, "version_info", (3, 11))

    def upload(out, repo, *, private):
        assert (Path(out) / "test.jsonl").read_bytes() == SAMPLE.read_bytes()
        calls.append((repo, private))
        return "offline"

    monkeypatch.setattr(cli, "push", upload)
    assert _publish(tmp_path, "--push") == 0
    assert calls == [("test/local", True)]


def test_python_310_rejects_push_before_assembly_but_allows_dry_run(tmp_path, monkeypatch, capsys):
    from lurebench import _optional

    monkeypatch.setattr(_optional, "version_info", (3, 10))
    monkeypatch.setitem(sys.modules, "huggingface_hub", SimpleNamespace(HfApi=object))
    out = tmp_path / "output"
    assert _publish(out, "--push") == 1
    assert not out.exists()
    assert "Python >=3.11" in capsys.readouterr().err
    assert _publish(out) == 0


def test_unsupported_detector_does_not_report_mixed_run_as_complete(monkeypatch, capsys):
    import json

    from lurebench import _optional

    monkeypatch.setattr(_optional, "version_info", (3, 10))
    for detector in ("binoculars", "llama-guard-3"):
        result = cli.main(["eval", "-d", str(SAMPLE), "-m", "heuristic-v0", "-m", detector, "--json"])
        out, err = capsys.readouterr()
        assert result == 1
        assert [row["detector"] for row in json.loads(out)] == ["heuristic-v0"]
        assert detector in err and "Python >=3.11" in err
