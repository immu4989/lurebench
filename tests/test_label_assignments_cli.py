"""Offline CLI checks using only benign synthetic messages."""

import hashlib
import json
import socket

import pytest

from lurebench import cli, label_assignments
from lurebench.label_evidence import load_label_evidence
from lurebench.schema import Lure, save_jsonl

ACK = "--include-private-source"
REVIEWERS = ["PRIVATE_z", "PRIVATE_a"]
RUBRIC = "PRIVATE_guide-v1"


def _prepare(root):
    return [
        "prepare-label-assignments", "--dataset", str(root / "PRIVATE_dataset.jsonl"),
        "--reviewer", REVIEWERS[0], "--reviewer", REVIEWERS[1], "--rubric", RUBRIC,
        "--out", str(root / "PRIVATE_packets"), ACK,
    ]


def _responses(root, operation, pin):
    return [
        f"{operation}-label-responses", "--dataset", str(root / "PRIVATE_dataset.jsonl"),
        "--coordinator", str(root / "PRIVATE_packets/coordinator.json"),
        "--expected-coordinator-sha256", pin, "--first", str(root / "PRIVATE_first.json"),
        "--second", str(root / "PRIVATE_second.json"),
        "--evidence" if operation == "verify" else "--out", str(root / "PRIVATE_evidence.json"),
    ]


def _run(capsys, argv, status):
    assert cli.main(argv) == status
    output = capsys.readouterr()
    assert "PRIVATE_" not in output.out + output.err
    assert "Traceback" not in output.err
    if status == 2:
        assert not output.out and 0 < len(output.err) < 256
        return
    assert not output.err and len(output.out) < 2048
    return json.loads(output.out)


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_offline_assignment_merge_and_replay(tmp_path, capsys, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected model or network access")

    monkeypatch.setattr(cli, "get_detector", forbidden)
    monkeypatch.setattr(cli, "get_generator", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    dataset = tmp_path / "PRIVATE_dataset.jsonl"
    packets = tmp_path / "PRIVATE_packets"
    evidence = tmp_path / "PRIVATE_evidence.json"
    cases = [
        Lure("PRIVATE_z1", "PRIVATE_The café opens at nine.", 0, "human", "benign"),
        Lure("PRIVATE_a2", "PRIVATE_The library is open.", 0, "human", "benign"),
    ]
    save_jsonl(cases, dataset)
    prepared = _run(capsys, _prepare(tmp_path), 0)
    pin = _sha(packets / "coordinator.json")
    assert prepared == {
        "records": 2, "coordinator_sha256": pin, "first_sha256": _sha(packets / "first.json"),
        "second_sha256": _sha(packets / "second.json"),
    }
    originals = {p: p.read_bytes() for p in packets.iterdir()}
    _run(capsys, _prepare(tmp_path), 2)
    judgments = [("benign", "uncertain"), ("unreviewed", "benign")]
    for index, slot in enumerate(("first", "second")):
        assignment = json.loads(originals[packets / f"{slot}.json"])
        tokens = {row["text"]: row["token"] for row in assignment["records"]}
        response = json.loads(originals[packets / f"{slot}-response.json"])
        assert response["assignment_sha256"] == prepared[f"{slot}_sha256"]
        assert all(row["judgment"] == "unreviewed" for row in response["records"])
        response["records"] = [
            {"token": tokens[case.text], "judgment": pair[index]}
            for case, pair in zip(cases, judgments, strict=True)
        ]
        if index == 0:
            response["records"].reverse()
        working = tmp_path / f"PRIVATE_{slot}.json"
        working.touch(mode=0o600)
        working.write_text(json.dumps(response), encoding="utf-8")

    merge = _responses(tmp_path, "merge", pin)
    verify = _responses(tmp_path, "verify", pin)
    _run(capsys, _responses(tmp_path, "merge", "0" * 64), 2)
    assert not evidence.exists()
    merged = _run(capsys, merge, 0)
    loaded = load_label_evidence(dataset, evidence)
    document = loaded["document"]
    assert document["reviewers"] == REVIEWERS and document["rubric"] == RUBRIC
    assert [row["id"] for row in document["records"]] == [case.id for case in cases]
    assert [row["judgments"] for row in document["records"]] == list(map(list, judgments))
    assert merged == {
        "records": 2, "coverage": loaded["review_coverage"], "matches_replay": True,
        "evidence_sha256": _sha(evidence),
        "first_response_sha256": _sha(tmp_path / "PRIVATE_first.json"),
        "second_response_sha256": _sha(tmp_path / "PRIVATE_second.json"),
    }
    _run(capsys, merge, 2)
    assert _run(capsys, verify, 0) == merged
    different = tmp_path / "PRIVATE_different.json"
    different.touch(mode=0o600)
    different.write_bytes(evidence.read_bytes() + b" ")
    before = _sha(different)
    assert _run(capsys, [*verify[:-1], str(different)], 1) == {
        **merged, "matches_replay": False, "evidence_sha256": before,
    }
    assert _sha(different) == before
    verify[verify.index("--first") + 1] = str(packets / "first.json")
    _run(capsys, verify, 2)
    assert originals == {p: p.read_bytes() for p in packets.iterdir()}


def test_required_exact_flags_and_redacted_parse_errors(tmp_path, capsys):
    parser = cli.build_parser()
    prepare = _prepare(tmp_path)
    merge = _responses(tmp_path, "merge", "a" * 64)
    verify = _responses(tmp_path, "verify", "a" * 64)
    invalid = [
        prepare[:-1], [*prepare, ACK], [*prepare[:-1], ACK[:-1]],
        [*prepare[:-1], ACK + "=PRIVATE_value"], [*prepare, "--reviewer", "PRIVATE_extra"],
        [*merge, ACK], [*verify, ACK], [*merge, "--evidence", "PRIVATE_other"],
        [*verify, "--out", "PRIVATE_other"],
    ]
    for argv in (prepare, merge, verify):
        invalid.extend([
            [*argv, "PRIVATE_extra"], [*argv, "--PRIVATE_unknown=PRIVATE_value"],
            ["--PRIVATE_unknown", *argv],
        ])
        for i in range(1, len(argv) - 1, 2):
            invalid.append([*argv[:i], *argv[i + 2:]])
            invalid.append([*argv[:i], argv[i][:-1], *argv[i + 1:]])
            invalid.append([*argv, f"{argv[i]}=PRIVATE_duplicate"])
    for argv in invalid:
        with pytest.raises(SystemExit) as rejected:
            parser.parse_args(argv)
        assert rejected.value.code == 2
        output = capsys.readouterr()
        assert not output.out and 0 < len(output.err) < 256
        assert all(s not in output.err for s in ("PRIVATE_", str(tmp_path), "Traceback"))
    assert not list(tmp_path.iterdir())


def test_exception_details_stay_private(tmp_path, capsys, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError(f"PRIVATE_details at {tmp_path}")

    for name, argv in (
        ("prepare_label_assignments", _prepare(tmp_path)),
        ("merge_label_responses", _responses(tmp_path, "merge", "a" * 64)),
        ("verify_label_responses", _responses(tmp_path, "verify", "a" * 64)),
    ):
        monkeypatch.setattr(label_assignments, name, fail)
        _run(capsys, argv, 2)


def test_invalid_receipts_are_not_printed(tmp_path, capsys, monkeypatch):
    result = {
        "records": 1, "coordinator_sha256": "PRIVATE_details", "first_sha256": "a" * 64,
        "second_sha256": "b" * 64,
    }
    monkeypatch.setattr(label_assignments, "prepare_label_assignments", lambda *a, **kw: result)
    _run(capsys, _prepare(tmp_path), 2)
    result["coordinator_sha256"] = "c" * 64
    result["records"] = 10001
    _run(capsys, _prepare(tmp_path), 2)
