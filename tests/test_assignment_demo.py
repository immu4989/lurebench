"""Independent checks of the synthetic dispatch and failure boundaries."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from lurebench import label_assignments as assignments
from scripts import run_label_assignments_demo as demo

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/run_label_assignments_demo.py"


def test_isolated_demo_shuffles_tokens_but_preserves_evidence(tmp_path):
    tokens, outputs = set(), []
    for i in range(2):
        target = tmp_path / f"private-{i}"
        command = [sys.executable, "-B", "-I", "-S", SCRIPT, "--out", target]

        def execute(command=command):
            return subprocess.run(command, cwd=tmp_path, capture_output=True, timeout=30)

        run = execute()
        assert run.returncode == 0 and not run.stderr
        assert b"Library notice" not in run.stdout and b"coordinator-" not in run.stdout
        summary = json.loads(run.stdout)
        assert summary["matches_replay"] and summary["swapped_responses_rejected"]
        assert summary["coverage"] == {
            "records": 5, "agreed_benign": 1, "agreed_fraud": 1, "disagreed": 1,
            "uncertain": 1, "unreviewed": 1,
        }
        outputs.append((target / "evidence.json").read_bytes())
        for slot in ("first", "second"):
            packet = json.loads((target / "packets" / f"{slot}.json").read_bytes())
            for row in packet["records"]:
                assert row["token"] not in tokens
                tokens.add(row["token"])
        if os.name == "posix":
            assert all(p.stat().st_mode & 0o077 == 0 for p in target.rglob("*"))
        assert execute().returncode == 2
        assert (target / "evidence.json").read_bytes() == outputs[-1]
    assert len(tokens) == 20 and outputs[0] == outputs[1]


def test_token_collision_fails_before_dispatch(tmp_path, monkeypatch):
    monkeypatch.setattr(assignments.secrets, "token_hex", lambda _: "0" * 32)
    dest = tmp_path / "collision"
    with pytest.raises(ValueError):
        demo.run(dest)
    assert not (dest / "packets").exists()
    assert not (dest / "dispatch.json").exists()


def test_publication_must_still_match_originals(tmp_path, monkeypatch):
    original = assignments._write_new

    def change(path, data):
        original(path, data)
        if path.name == "coordinator.json":
            with (path.parent / "second.json").open("ab") as stream:
                stream.write(b" ")

    monkeypatch.setattr(assignments, "_write_new", change)
    dest = tmp_path / "changed"
    with pytest.raises(ValueError, match="changed"):
        demo.run(dest)
    assert not (dest / "dispatch.json").exists()
    assert not (dest / "merge.json").exists()


def test_maximum_cohort_and_multibyte_identifier_roundtrip(tmp_path):
    """Exercise the actual packet, mapping and evidence budgets at the row limit."""
    dataset, output = tmp_path / "max.jsonl", tmp_path / "dispatch"
    dataset.write_bytes(b"".join(
        json.dumps({
            "id": f"{i:05d}" + "ñ" * 251, "label": 0, "text": "Same library notice.",
            "source": "human", "typology": "benign",
        }, ensure_ascii=False).encode("utf-8") + b"\n"
        for i in range(10_000)
    ))
    receipt = assignments.prepare_label_assignments(
        dataset, output, reviewers=["a", "b"], rubric="policy", include_private_source=True,
    )
    sources = (dataset, output / "coordinator.json", output / "first-response.json",
               output / "second-response.json", tmp_path / "merged.json")
    options = {"expected_coordinator_sha256": receipt["coordinator_sha256"]}
    merged = assignments.merge_label_responses(*sources, **options)
    assert merged["coverage"]["unreviewed"] == receipt["records"] == 10_000
    assert merged == assignments.verify_label_responses(*sources, **options)
