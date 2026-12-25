"""Offline CLI contracts for private, synthetic reference-label replay."""

import builtins
import json
import socket

import pytest

from lurebench import cli
from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_rates import write_label_rates
from lurebench.label_sensitivity import SOURCE_NAMES, write_label_sensitivity
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

ACK = "--include-private-source"


def _sources(tmp_path, kind):
    dataset = tmp_path / "PRIVATE_dataset.jsonl"
    save_jsonl([Lure("PRIVATE_id", "PRIVATE_message", 1, "ai", "phishing")], dataset)
    paths = [dataset]
    for name in ("baseline", "candidate"):
        study = tmp_path / name
        prepare_trials(dataset, study, task="fraud", name=name, context="PRIVATE_context",
                       trials=2, threshold=0.5)
        paths.extend((study / "plan.json", study / "outcomes.json"))
    evidence = tmp_path / "PRIVATE_evidence.json"
    prepare_label_evidence(dataset, evidence, reviewers=["PRIVATE_a", "PRIVATE_b"],
                           rubric="PRIVATE_rubric")
    paths.append(evidence)
    report = tmp_path / "PRIVATE_report.json"
    write = write_label_rates if kind == "rates" else write_label_sensitivity
    write(*paths, report)
    return paths, report


def _export(paths, report, bundle):
    flags = [part for name, path in zip(SOURCE_NAMES, paths, strict=True)
             for part in ("--" + name.replace("_", "-"), str(path))]
    return ["export-label-review", *flags, "--report", str(report), "--out", str(bundle)]


def _run(capsys, argv, status):
    assert cli.main(argv) == status
    output = capsys.readouterr()
    for marker in ("PRIVATE_", "Traceback"):
        assert marker not in output.out + output.err
    if status == 2:
        assert output.err.strip() and not output.out
        return
    assert not output.err
    return json.loads(output.out)


def _offline(monkeypatch):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "openai", "anthropic", "inspect_ai"}:
            pytest.fail("private label review imported a model or provider")
        return original(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("private label review attempted network or model access")

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(cli, "get_detector", forbidden)
    monkeypatch.setattr(cli, "get_generator", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


@pytest.mark.parametrize("kind", ["sensitivity", "rates"])
def test_private_offline_roundtrip_and_exit_codes(kind, tmp_path, capsys, monkeypatch):
    paths, report = _sources(tmp_path, kind)
    bundle = tmp_path / "PRIVATE_bundle"
    export = [*_export(paths, report, bundle), "--kind", kind, ACK]
    verify = ["verify-label-review", "--bundle", str(bundle), "--kind", kind]
    _offline(monkeypatch)

    exported = _run(capsys, export, 0)
    assert exported["schema"] == "lurebench-label-review-export-v1"
    assert exported["files"] == 8
    assert exported["bytes"] == sum(p.stat().st_size for p in bundle.iterdir())
    _run(capsys, export, 2)  # publication never overwrites
    verified = _run(capsys, verify, 0)
    assert verified["schema"] == "lurebench-label-review-verification-v1"
    assert verified["manifest_sha256"] == exported["manifest_sha256"]
    for result in (exported, verified):
        assert result["kind"] == kind and result["matches_replay"] is True
        assert result["records"] == 1 and result["trials_per_record"] == 2
        assert result["limitations"]

    other = "rates" if kind == "sensitivity" else "sensitivity"
    assert _run(capsys, [*verify[:-1], other], 1)["kind"] == other
    for name in ("report.json", "manifest.json"):
        path = bundle / name
        original = path.read_bytes()
        path.write_bytes(b"PRIVATE_malformed")
        before = path.stat().st_mtime_ns
        mismatch = _run(capsys, verify, 1)
        assert mismatch["matches_replay"] is False
        assert mismatch["report_matches"] is (name == "manifest.json")
        assert mismatch["manifest_matches"] is False
        assert path.read_bytes() == b"PRIVATE_malformed" and path.stat().st_mtime_ns == before
        path.write_bytes(original)
    (bundle / "evidence.json").write_bytes(b"PRIVATE_invalid_source")
    _run(capsys, verify, 2)

    report.write_bytes(b"PRIVATE_wrong_report")
    absent = tmp_path / "PRIVATE_rejected"
    _run(capsys, [*_export(paths, report, absent), "--kind", kind, ACK], 2)
    assert not absent.exists()


def test_exact_required_options_and_redacted_parse_errors(tmp_path, capsys):
    secret = tmp_path / "PRIVATE_argument"
    export = _export([secret] * len(SOURCE_NAMES), secret, secret)
    verify = ["verify-label-review", "--bundle", str(secret)]
    kind = ["--kind", "rates"]
    parser = cli.build_parser()
    missing_path = [
        [*export[:i], *export[i + 2:], *kind, ACK] for i in range(1, len(export), 2)
    ]
    for argv in (
        *missing_path,
        [*export, *kind],
        [*export, ACK],
        [*export, *kind, "--include-private-sourc"],
        [*export, *kind, ACK + "=PRIVATE_value"],
        [*export, ACK, "--kin", "rates"],
        [*export, ACK, "--kind", "PRIVATE_kind"],
        [*export, ACK, *kind, "--PRIVATE_unknown", str(secret)],
        [*export, *kind, ACK, "--dataset", str(secret)],
        [*export, *kind, ACK, "--out", str(secret)],
        [*export, *kind, ACK, "--kind", "sensitivity"],
        verify,
        ["verify-label-review", *kind],
        [*verify, "--kind", "PRIVATE_kind"],
        [*verify, "--kind", "Rates"],
        [*verify, "--kin", "rates"],
        ["verify-label-review", *kind, "--bund", str(secret)],
        [*verify, *kind, ACK],
        [*verify, *kind, "--bundle", str(secret)],
        [*verify, *kind, "--kind=sensitivity"],
        [*verify, *kind, str(secret)],
        [*verify, *kind, "--PRIVATE_unknown=PRIVATE_value"],
        ["--PRIVATE_unknown", *verify, *kind],
    ):
        with pytest.raises(SystemExit) as rejected:
            parser.parse_args(argv)
        assert rejected.value.code == 2
        output = capsys.readouterr()
        assert output.err.strip() and not output.out
        for marker in ("PRIVATE_", str(tmp_path), "Traceback"):
            assert marker not in output.err
    assert not secret.exists()

    # The original trial-review verification parser retains its normal behavior.
    assert parser.parse_args(["verify-trial-review", "--bund", "trial"]).bundle == "trial"
    with pytest.raises(SystemExit) as rejected:
        parser.parse_args(["verify-trial-review", "--bundle", "trial", "--ordinary-typo"])
    assert rejected.value.code == 2
    assert "--ordinary-typo" in capsys.readouterr().err


def test_exception_details_never_reach_either_stream(tmp_path, capsys, monkeypatch):
    from lurebench import label_review

    secret = tmp_path / "PRIVATE_location"

    def fail(*args, **kwargs):
        raise OSError(f"PRIVATE_message at {secret}")

    monkeypatch.setattr(label_review, "export_label_review", fail)
    monkeypatch.setattr(label_review, "verify_label_review", fail)
    export = _export([secret] * len(SOURCE_NAMES), secret, secret)
    _run(capsys, [*export, "--kind", "rates", ACK], 2)
    _run(capsys, ["verify-label-review", "--bundle", str(secret), "--kind", "sensitivity"], 2)
