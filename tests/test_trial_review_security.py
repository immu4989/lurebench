"""Malformed result bytes must not weaken the private source admission boundary."""
import json
import os

import pytest
from test_trial_review import evidence as evidence
from test_trial_review import export, snapshot
from test_trial_review import sources as sources

from lurebench import trial_review as review
from lurebench.cli import main


@pytest.mark.parametrize("name", ["report.json", "manifest.json"])
@pytest.mark.parametrize("payload", [b"", b"\xff", b"\n"])
def test_readable_malformed_result_is_read_only_mismatch(evidence, tmp_path, capsys, name, payload):
    target = tmp_path / "bundle"
    export(evidence, target)
    (target / name).write_bytes(payload)
    before = snapshot(target.iterdir())

    assert main(["verify-trial-review", "--bundle", str(target)]) == 1
    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert not result["matches_replay"]
    assert result["report_matches"] is (name != "report.json")
    assert not result["manifest_matches"]
    assert not captured.err
    assert str(tmp_path) not in captured.out
    assert snapshot(target.iterdir()) == before


@pytest.mark.parametrize("name", review.FILES[:-1])
def test_empty_source_remains_invalid(evidence, tmp_path, capsys, name):
    target = tmp_path / "bundle"
    export(evidence, target)
    (target / name).write_bytes(b"")
    before = snapshot(target.iterdir())

    assert main(["verify-trial-review", "--bundle", str(target)]) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert str(tmp_path) not in captured.err
    assert snapshot(target.iterdir()) == before


@pytest.mark.parametrize("name", ["report.json", "manifest.json"])
def test_result_size_limits_remain_enforced(evidence, tmp_path, monkeypatch, name):
    target = tmp_path / "bundle"
    export(evidence, target)
    if name == "report.json":
        monkeypatch.setattr(review, "LIMITS", (*review.LIMITS[:-1], 1))
    else:
        monkeypatch.setattr(review, "MAX_MANIFEST_BYTES", 1)
    with pytest.raises(ValueError, match="bounded size"):
        review.verify_trial_review(target)


@pytest.mark.skipif(os.name != "posix", reason="POSIX private mode-bit profile")
@pytest.mark.parametrize("name", ["report.json", "manifest.json"])
def test_empty_result_still_requires_private_permissions(evidence, tmp_path, name):
    target = tmp_path / "bundle"
    export(evidence, target)
    path = target / name
    path.write_bytes(b"")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="group or world"):
        review.verify_trial_review(target)


def test_empty_report_cannot_be_exported_or_repaired(evidence, tmp_path):
    evidence[-1].write_bytes(b"")
    before = snapshot(evidence)
    target = tmp_path / "bundle"
    with pytest.raises(ValueError, match="exactly reproduce"):
        export(evidence, target)
    assert not target.exists()
    assert snapshot(evidence) == before
