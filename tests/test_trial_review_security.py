"""Malformed result bytes must not weaken the private source admission boundary."""
import json
import os

import pytest
from test_trial_review import evidence as evidence
from test_trial_review import export, snapshot
from test_trial_review import sources as sources

from lurebench import trial_review as review
from lurebench.cli import main
from lurebench.predictions import _json_bytes
from lurebench.trial_slice_comparison import compare_trial_slices


def test_group_export_does_not_treat_an_abbreviation_as_consent(tmp_path):
    options = ("dataset", "baseline-plan", "baseline-outcomes", "baseline-slices",
               "candidate-plan", "candidate-outcomes", "candidate-slices", "report", "out")
    args = [part for name in options for part in ("--" + name, str(tmp_path / name))]
    with pytest.raises(SystemExit) as exc:
        main(["export-trial-review", *args, "--include"])
    assert exc.value.code == 2
    assert not (tmp_path / "out").exists()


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


def test_self_consistent_substitution_during_export_is_not_the_captured_study(
    evidence, tmp_path, monkeypatch,
):
    target = tmp_path / "bundle"
    original = review.verify_trial_review
    before = snapshot(evidence)

    def substitute_then_verify(root):
        # All individual files are valid and the new directory can replay on
        # its own. Its receipt must not be issued for the original sources.
        changed = root / "candidate-outcomes.json"
        changed.write_bytes(changed.read_bytes() + b"\n")
        report = compare_trial_slices(*(root / name for name in review.FILES[:-1]))
        (root / "report.json").write_bytes(_json_bytes(report))
        raw = {name: (root / name).read_bytes() for name in review.FILES}
        (root / "manifest.json").write_bytes(_json_bytes(review._manifest(raw)))
        result = original(root)
        assert result["matches_replay"] is True
        return result

    monkeypatch.setattr(review, "verify_trial_review", substitute_then_verify)
    with pytest.raises(ValueError, match="captured study"):
        export(evidence, target)
    assert snapshot(evidence) == before
