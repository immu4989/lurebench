"""Offline public-API checks for private, synthetic two-reviewer assignments."""

import hashlib
import json
import os
import re
import stat
from collections import Counter

import pytest

from lurebench.label_assignments import (
    merge_label_responses,
    prepare_label_assignments,
    verify_label_responses,
)
from lurebench.label_evidence import load_label_evidence, prepare_label_evidence
from lurebench.label_rates import compare_label_rates
from lurebench.label_sensitivity import compare_label_sensitivity
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

REVIEWERS = ["synthetic-z", "synthetic-a"]
RUBRIC = "practice-v1"
SLOTS = ("first", "second")
SHARED = "The garden has three benches."
# Unsorted IDs and manual judgments, independent of the stored benign labels.
CASES = [
    ("case-z", SHARED, ("benign", "benign")),
    ("case-a", "  Café 🌱\r\nSecond line.\t", ("fraud", "fraud")),
    ("case-m", "The library is open.", ("benign", "fraud")),
    ("case-c", SHARED, ("benign", "benign")),
    ("case-x", "It is sunny.", ("uncertain", "benign")),
    ("case-b", "The path is quiet.", ("fraud", "unreviewed")),
]


def _canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _private(path, raw):
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(raw)
    return path


def _snapshot(paths):
    return {p: (_sha(p), p.stat().st_mtime_ns, p.stat().st_mode) for p in paths}


@pytest.fixture
def dataset(tmp_path):
    path = tmp_path / "synthetic.jsonl"
    save_jsonl([Lure(key, text, 0, "human", "benign", meta={"note": "private-note"})
                for key, text, _ in CASES], path)
    return path


def _prepare(dataset, packet):
    return prepare_label_assignments(dataset, packet, reviewers=REVIEWERS, rubric=RUBRIC,
                                     include_private_source=True)


@pytest.fixture
def packet(tmp_path, dataset):
    folder = tmp_path / "originals"
    summary = _prepare(dataset, folder)
    return folder, summary["coordinator_sha256"]


@pytest.mark.parametrize("options", [
    {}, {"include_private_source": False}, {"include_private_source": 1},
    {"include_private_source": "true"},
])
def test_private_text_requires_literal_consent(dataset, tmp_path, options):
    output = tmp_path / "rejected"
    with pytest.raises(ValueError):
        prepare_label_assignments(dataset, output, reviewers=REVIEWERS, rubric=RUBRIC, **options)
    assert not output.exists()


@pytest.mark.parametrize("bad", ["  ", "x\n", "x\x7f", "x\x85", "x\ud800", "é" * 257])
@pytest.mark.parametrize("field", ["reviewer", "rubric"])
def test_review_identifiers_are_bounded(dataset, tmp_path, field, bad):
    output = tmp_path / "rejected"
    reviewers = [bad, REVIEWERS[1]] if field == "reviewer" else REVIEWERS
    rubric = bad if field == "rubric" else RUBRIC
    with pytest.raises(ValueError):
        prepare_label_assignments(dataset, output, reviewers=reviewers, rubric=rubric,
                                  include_private_source=True)
    assert not output.exists()


def test_text_limit_counts_utf8_bytes_not_characters(tmp_path):
    limit = "é" * 32768
    for name, text in (("limit", limit), ("over", limit + "a"), ("blank", " \t")):
        dataset = tmp_path / f"{name}.jsonl"
        save_jsonl([Lure("case", text, 0, "human", "benign")], dataset)
        output = tmp_path / name
        if name == "limit":
            assert _prepare(dataset, output)["records"] == 1
            assert _read(output / "first.json")["records"][0]["text"] == text
        else:
            with pytest.raises(ValueError):
                _prepare(dataset, output)
            assert not output.exists()


def test_fresh_separate_private_packets_and_blank_templates(dataset, tmp_path):
    before = _snapshot([dataset])
    seen = set()
    for name in ("initial", "repeat"):
        folder = tmp_path / name
        summary = _prepare(dataset, folder)
        assert {p.name for p in folder.iterdir()} == {
            "coordinator.json", "first.json", "second.json",
            "first-response.json", "second-response.json",
        }
        assert stat.S_ISDIR(folder.lstat().st_mode)
        if os.name == "posix":
            assert stat.S_IMODE(folder.stat().st_mode) == 0o700
        for path in folder.iterdir():
            assert stat.S_ISREG(path.lstat().st_mode)
            if os.name == "posix":
                assert stat.S_IMODE(path.stat().st_mode) == 0o600
            assert path.read_bytes() == _canonical(_read(path))
        assert summary == {
            "schema": "lurebench-label-assignments-export-v1", "records": len(CASES),
            "coordinator_sha256": _sha(folder / "coordinator.json"),
            "first_sha256": _sha(folder / "first.json"),
            "second_sha256": _sha(folder / "second.json"),
            "contains_private_text": True, "independence_verified": False,
        }
        for slot in SLOTS:
            assignment = _read(folder / f"{slot}.json")
            rows = assignment["records"]
            assert assignment == {
                "schema": "lurebench-label-assignment-v1", "task": "fraud",
                "rubric": RUBRIC, "records": rows,
            }
            assert all(set(row) == {"token", "text"} for row in rows)
            assert Counter(row["text"] for row in rows) == Counter(text for _, text, _ in CASES)
            tokens = {row["token"] for row in rows}
            assert len(tokens) == len(CASES) and seen.isdisjoint(tokens)
            assert all(re.fullmatch("[0-9a-f]{32}", token) for token in tokens)
            seen.update(tokens)
            template = _read(folder / f"{slot}-response.json")
            blank = template["records"]
            assert template == {
                "schema": "lurebench-label-response-v1",
                "assignment_sha256": summary[f"{slot}_sha256"], "records": blank,
            }
            assert sorted(row["token"] for row in blank) == sorted(tokens)
            assert all(row == {"token": row["token"], "judgment": "unreviewed"} for row in blank)
    assert _snapshot([dataset]) == before


def test_preparation_requires_new_directory(dataset, packet):
    folder, _ = packet
    before = _snapshot(folder.iterdir())
    with pytest.raises((FileExistsError, ValueError)):
        _prepare(dataset, folder)
    assert _snapshot(folder.iterdir()) == before


@pytest.fixture
def responses(packet, tmp_path):
    folder, _ = packet
    paths = []
    for index, slot in enumerate(SLOTS):
        assignment = _read(folder / f"{slot}.json")
        answers = {text: pair[index] for _, text, pair in CASES}
        by_token = {row["token"]: answers[row["text"]] for row in assignment["records"]}
        response = _read(folder / f"{slot}-response.json")
        for row in response["records"]:
            row["judgment"] = by_token[row["token"]]
        response["records"].reverse()
        paths.append(_private(tmp_path / f"working-{slot}.json", _canonical(response)))
    return paths


def test_manual_decisions_replay_as_standard_evidence(dataset, packet, responses, tmp_path):
    folder, pin = packet
    sources = (dataset, folder / "coordinator.json", *responses)
    before = _snapshot([dataset, *folder.iterdir(), *responses])
    expected = prepare_label_evidence(dataset, tmp_path / "blank.json",
                                      reviewers=REVIEWERS, rubric=RUBRIC)
    for row, (key, _, pair) in zip(expected["records"], CASES, strict=True):
        assert row["id"] == key
        row["judgments"] = list(pair)
    output = tmp_path / "merged.json"
    result = merge_label_responses(*sources, output, expected_coordinator_sha256=pin)
    assert output.read_bytes() == _canonical(expected)
    assert stat.S_ISREG(output.lstat().st_mode)
    if os.name == "posix":
        assert stat.S_IMODE(output.stat().st_mode) == 0o600
    coverage = load_label_evidence(dataset, output)["review_coverage"]
    assert result == {
        "schema": "lurebench-label-response-replay-v1", "records": len(CASES),
        "coordinator_sha256": pin, "coverage": coverage, "matches_replay": True,
        "evidence_sha256": _sha(output), "first_response_sha256": _sha(responses[0]),
        "second_response_sha256": _sha(responses[1]), "independence_verified": False,
    }
    assert verify_label_responses(*sources, output, expected_coordinator_sha256=pin) == result
    with pytest.raises((FileExistsError, ValueError)):
        merge_label_responses(*sources, output, expected_coordinator_sha256=pin)
    assert output.read_bytes() == _canonical(expected)
    assert _snapshot([dataset, *folder.iterdir(), *responses]) == before


@pytest.mark.parametrize("index", [0, 1], ids=SLOTS)
def test_equal_text_tokens_stay_distinct_across_reordering(dataset, packet, responses, tmp_path,
                                                          index):
    folder, pin = packet
    assignment = _read(folder / f"{SLOTS[index]}.json")
    twins = [row["token"] for row in assignment["records"] if row["text"] == SHARED]
    # Neither reviewer knows which ID each token represents. Mark one twin at
    # a time: the changed ID must be stable across orderings and differ by token.
    marked = []
    for number, token in enumerate(twins):
        response = _read(responses[index])
        for row in response["records"]:
            if row["token"] == token:
                row["judgment"] = "uncertain"
        working = responses.copy()
        working[index] = _private(tmp_path / f"mark-{number}.json", _canonical(response))
        output = tmp_path / f"merged-{number}.json"
        sources = (dataset, folder / "coordinator.json", *working)
        merge_label_responses(*sources, output, expected_coordinator_sha256=pin)
        rows = _read(output)["records"]
        shared = {row["id"]: row["judgments"] for row in rows if row["id"] in {"case-z", "case-c"}}
        assert sorted(pair[index] for pair in shared.values()) == ["benign", "uncertain"]
        assert all(pair[1 - index] == "benign" for pair in shared.values())
        marked.append(next(key for key, pair in shared.items() if pair[index] == "uncertain"))

        response["records"].reverse()
        raw = json.dumps(response, indent=2).encode()
        working[index] = _private(tmp_path / f"reordered-{number}.json", raw)
        reordered = (dataset, folder / "coordinator.json", *working)
        replay = verify_label_responses(*reordered, output, expected_coordinator_sha256=pin)
        assert replay["matches_replay"] is True
        assert replay[f"{SLOTS[index]}_response_sha256"] == _sha(working[index])
        other = tmp_path / f"repeat-{number}.json"
        merge_label_responses(*reordered, other, expected_coordinator_sha256=pin)
        assert output.read_bytes() == other.read_bytes()
    assert set(marked) == {"case-z", "case-c"}


def test_merged_evidence_feeds_both_existing_reports(dataset, packet, responses, tmp_path):
    folder, pin = packet
    evidence = tmp_path / "evidence.json"
    summary = merge_label_responses(dataset, folder / "coordinator.json", *responses, evidence,
                                    expected_coordinator_sha256=pin)
    # Pending trial grids are enough to exercise both consumers without inference.
    paths = [dataset]
    for name in ("baseline", "candidate"):
        study = tmp_path / name
        prepare_trials(dataset, study, task="fraud", name=name, context="synthetic",
                       trials=2, threshold=0.5)
        paths.extend([study / "plan.json", study / "outcomes.json"])
    report = compare_label_sensitivity(*paths, evidence)
    assert report["sources"]["evidence_sha256"] == summary["evidence_sha256"]
    assert report["review_coverage"] == summary["coverage"]
    assert [case["allowed_labels"] for case in report["analysis"]["cases"]] == [
        [0], [1], [0, 1], [0], [0, 1], [0, 1],
    ]
    assert compare_label_rates(*paths, evidence)["reference_report"] == report


def test_readable_mismatches_are_not_repaired(dataset, packet, responses, tmp_path):
    folder, pin = packet
    sources = (dataset, folder / "coordinator.json", *responses)
    output = tmp_path / "merged.json"
    result = merge_label_responses(*sources, output, expected_coordinator_sha256=pin)
    changed = _private(tmp_path / "different-bytes.json", output.read_bytes() + b"\n")
    before = _snapshot([changed, output, *sources])
    mismatch = verify_label_responses(*sources, changed, expected_coordinator_sha256=pin)
    assert mismatch == {**result, "matches_replay": False, "evidence_sha256": _sha(changed)}
    blank = folder / "second-response.json"
    replay = verify_label_responses(dataset, sources[1], responses[0], blank, output,
                                    expected_coordinator_sha256=pin)
    assert replay["matches_replay"] is False
    assert replay["second_response_sha256"] == _sha(blank)
    assert replay["coverage"]["unreviewed"] == len(CASES)
    assert _snapshot([changed, output, *sources]) == before


def _reject(tmp_path, dataset, coordinator, first, second, pin):
    output = tmp_path / "rejected.json"
    evidence = tmp_path / "blank.json"
    prepare_label_evidence(dataset, evidence, reviewers=REVIEWERS, rubric=RUBRIC)
    sources = (dataset, coordinator, first, second)
    before = _snapshot([*sources, evidence])
    with pytest.raises(ValueError):
        merge_label_responses(*sources, output, expected_coordinator_sha256=pin)
    assert not output.exists()
    with pytest.raises(ValueError):
        verify_label_responses(*sources, evidence, expected_coordinator_sha256=pin)
    assert _snapshot([*sources, evidence]) == before


@pytest.mark.parametrize("change", ["swap", "assignment", "pin", "coordinator", "dataset"])
def test_reconciliation_requires_exact_bound_sources(dataset, packet, responses, tmp_path, change):
    folder, pin = packet
    coordinator = folder / "coordinator.json"
    first, second = responses
    if change == "swap":
        first, second = second, first
    elif change == "assignment":
        first = folder / "first.json"
    elif change == "pin":
        pin = ("1" if pin[0] == "0" else "0") + pin[1:]
    elif change == "coordinator":
        coordinator = _private(tmp_path / "copy.json", coordinator.read_bytes() + b"\n")
    elif change == "dataset":
        dataset = _private(tmp_path / "copy.jsonl", dataset.read_bytes() + b"\n")
    _reject(tmp_path, dataset, coordinator, first, second, pin)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
@pytest.mark.parametrize("kind", ["coordinator", "first", "second", "symlink"])
def test_private_inputs_must_be_owner_only_regular_files(dataset, packet, responses, tmp_path,
                                                         kind):
    folder, pin = packet
    paths = {"coordinator": folder / "coordinator.json", "first": responses[0],
             "second": responses[1]}
    copy = tmp_path / "copy.json"
    if kind == "symlink":
        copy.symlink_to(paths["first"])
        paths["first"] = copy
    else:
        _private(copy, paths[kind].read_bytes()).chmod(0o640)
        paths[kind] = copy
    _reject(tmp_path, dataset, **paths, pin=pin)


@pytest.mark.parametrize("change", [
    "missing", "extra", "duplicate", "other-token", "other-digest", "judgment",
    "extra-field", "extra-row-field", "duplicate-key", "utf-16", "over-limit",
])
def test_invalid_responses_do_not_produce_evidence(dataset, packet, responses, tmp_path, change):
    folder, pin = packet
    first, second = responses
    document = _read(second)
    rows = document["records"]
    if change == "missing":
        rows.pop()
    elif change == "extra":
        rows.append(rows[0])
    elif change == "duplicate":
        rows[1]["token"] = rows[0]["token"]
    elif change == "other-token":
        rows[0]["token"] = _read(first)["records"][0]["token"]
    elif change == "other-digest":
        document["assignment_sha256"] = _read(first)["assignment_sha256"]
    elif change == "judgment":
        rows[0]["judgment"] = "pending"
    elif change == "extra-field":
        document["note"] = "extra"
    elif change == "extra-row-field":
        rows[0]["note"] = "extra"
    raw = _canonical(document)
    if change == "duplicate-key":
        raw = raw.replace(b'{"judgment":', b'{"judgment":"benign","judgment":', 1)
    elif change == "utf-16":
        raw = raw.decode().encode("utf-16")
    elif change == "over-limit":
        raw = raw.ljust(16 * 1024 * 1024 + 1)
    invalid = _private(tmp_path / "invalid.json", raw)
    _reject(tmp_path, dataset, folder / "coordinator.json", first, invalid, pin)
