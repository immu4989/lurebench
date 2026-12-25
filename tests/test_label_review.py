"""Offline API contracts for private, source-replayed label review bundles."""

import builtins
import hashlib
import json
import socket

import pytest

from lurebench import detectors
from lurebench import label_review as review
from lurebench.label_evidence import prepare_label_evidence
from lurebench.label_rates import compare_label_rates
from lurebench.label_sensitivity import compare_label_sensitivity
from lurebench.predictions import _json_bytes
from lurebench.schema import Lure, save_jsonl
from lurebench.trials import prepare_trials

PRODUCERS = {"sensitivity": compare_label_sensitivity, "rates": compare_label_rates}
SOURCE_FILES = {
    "dataset": "dataset.jsonl",
    "baseline_plan": "baseline-plan.json",
    "baseline_outcomes": "baseline-outcomes.json",
    "candidate_plan": "candidate-plan.json",
    "candidate_outcomes": "candidate-outcomes.json",
    "evidence": "evidence.json",
}
FILES = (*SOURCE_FILES.values(), "report.json")
LIMITATIONS = list(review.LIMITATIONS)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "openai", "anthropic", "inspect_ai"}:
            pytest.fail("label review imported a model or provider framework")
        return original(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("label review attempted network access or detector construction")

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(detectors, "get_detector", forbidden)
    monkeypatch.setattr(detectors, "get_detector_class", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket.socket, "connect_ex", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _snapshot(paths):
    return {p: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_mode) for p in paths}


@pytest.fixture(params=PRODUCERS)
def kind(request):
    return request.param


@pytest.fixture
def supplied(tmp_path, kind):
    root = tmp_path / "PRIVATE-originals"
    root.mkdir()
    dataset = root / "messages.jsonl"
    save_jsonl([
        Lure("PRIVATE-a", "PRIVATE-body café", 1, "ai", "phishing", meta={"note": "PRIVATE-meta"}),
        Lure("PRIVATE-b", "PRIVATE-body two", 0, "human", "benign"),
    ], dataset)
    # All six documents are valid but deliberately not normalized. Bind each
    # dependent document to the bytes that will actually be supplied.
    dataset.write_bytes(dataset.read_bytes().replace(b"\n", b"\r\n"))
    sources = [dataset]
    for side, score in (("baseline", .2), ("candidate", .8)):
        study = root / side
        prepare_trials(dataset, study, task="fraud", name=side, context="PRIVATE-context",
                       trials=3, threshold=.7)
        plan, outcomes = study / "plan.json", study / "outcomes.json"
        plan.write_bytes(b" " + plan.read_bytes())
        grid = json.loads(outcomes.read_bytes())
        grid["plan_sha256"] = _sha(plan.read_bytes())
        grid["outcomes"][0].update(status="scored", score=score)
        grid["outcomes"][1].update(status="abstained")
        grid["outcomes"][3].update(status="error", error_code="timeout")
        outcomes.write_bytes(_json_bytes(grid) + b"\t")
        sources.extend((plan, outcomes))
    evidence = root / "judgments.json"
    document = prepare_label_evidence(dataset, evidence, reviewers=["PRIVATE-r1", "PRIVATE-r2"],
                                      rubric="PRIVATE-rubric")
    document["records"][0]["judgments"] = ["benign", "benign"]
    document["records"][1]["judgments"] = ["fraud", "benign"]
    evidence.write_bytes(b"\n" + _json_bytes(document))
    sources.append(evidence)
    report = root / "supplied.json"
    report.write_bytes(_json_bytes(PRODUCERS[kind](*sources)))
    return (*sources, report)


@pytest.fixture
def bundle(tmp_path, supplied, kind):
    target = tmp_path / "bundle"
    review.export_label_review(*supplied, target, kind=kind, include_private_source=True)
    return target


def _manifest(raw, kind):
    return _json_bytes({
        "schema": "lurebench-label-review-bundle-v1", "kind": kind,
        "contains_private_source": True,
        "files": {name: {"bytes": len(data), "sha256": _sha(data)} for name, data in raw.items()},
        "limitations": LIMITATIONS,
    })


def _rehash(bundle, kind):
    raw = {name: (bundle / name).read_bytes() for name in FILES}
    (bundle / "manifest.json").write_bytes(_manifest(raw, kind))


def _assert_receipt(actual, expected):
    assert actual == expected
    # Python equality alone admits 1 for true and 2.0 for 2.
    assert _json_bytes(actual) == _json_bytes(expected)
    assert b"PRIVATE-" not in _json_bytes(actual)


def _verify(bundle, kind, *, manifest, report):
    before = _snapshot(bundle.iterdir())
    result = review.verify_label_review(bundle, kind=kind)
    assert _snapshot(bundle.iterdir()) == before
    _assert_receipt(result, {
        "schema": "lurebench-label-review-verification-v1", "kind": kind,
        "matches_replay": manifest and report, "manifest_matches": manifest,
        "report_matches": report, "records": 2, "trials_per_record": 3,
        "manifest_sha256": _sha(before[bundle / "manifest.json"][0]),
        "report_sha256": _sha(before[bundle / "report.json"][0]),
        "limitations": LIMITATIONS,
    })


def test_exact_export_and_relocation_without_originals(tmp_path, supplied, kind):
    before = _snapshot(supplied)
    raw = {name: before[path][0] for name, path in zip(FILES, supplied, strict=True)}
    report = json.loads(raw["report.json"])
    reference = report["reference_report"] if kind == "rates" else report
    assert reference["sources"] == {
        name + "_sha256": _sha(raw[filename]) for name, filename in SOURCE_FILES.items()
    }
    assert reference["analysis"]["cases"][0]["allowed_labels"] == [0]
    assert reference["analysis"]["outcomes"]["candidate"]["pending"] == 3
    manifest = _manifest(raw, kind)
    target = tmp_path / "bundle"
    result = review.export_label_review(*supplied, target, kind=kind, include_private_source=True)
    assert _snapshot(supplied) == before
    assert {p.name: p.read_bytes() for p in target.iterdir()} == {**raw, "manifest.json": manifest}
    assert b"PRIVATE-" not in manifest
    _assert_receipt(result, {
        "schema": "lurebench-label-review-export-v1", "kind": kind, "matches_replay": True,
        "files": 8, "bytes": sum(map(len, raw.values())) + len(manifest),
        "records": 2, "trials_per_record": 3, "manifest_sha256": _sha(manifest),
        "limitations": LIMITATIONS,
    })
    supplied[0].parent.rename(tmp_path / "retained")
    relocated = target.rename(tmp_path / "relocated")
    _verify(relocated, kind, manifest=True, report=True)


@pytest.mark.parametrize("options", [
    {}, {"include_private_source": False}, {"include_private_source": None},
    {"include_private_source": 1}, {"include_private_source": "true"},
])
def test_export_requires_literal_private_source_consent(supplied, kind, tmp_path, options):
    target = tmp_path / "rejected"
    with pytest.raises(ValueError):
        review.export_label_review(*supplied, target, kind=kind, **options)
    assert not target.exists()


@pytest.mark.parametrize("options,error", [
    ({}, TypeError), ({"kind": None}, ValueError), ({"kind": True}, ValueError),
    ({"kind": "Rates"}, ValueError), ({"kind": "sensitivity "}, ValueError),
])
def test_kind_is_required_and_exact(supplied, bundle, tmp_path, options, error):
    target = tmp_path / "rejected"
    with pytest.raises(error):
        review.export_label_review(*supplied, target, include_private_source=True, **options)
    assert not target.exists()
    with pytest.raises(error):
        review.verify_label_review(bundle, **options)


def _reject_export(bundle, kind):
    inputs = [bundle / name for name in FILES]
    before = _snapshot(inputs)
    target = bundle.with_name("rejected")
    with pytest.raises(ValueError):
        review.export_label_review(*inputs, target, kind=kind, include_private_source=True)
    assert not target.exists()
    assert _snapshot(inputs) == before


def test_explicit_other_kind_is_not_inferred_from_files(bundle, kind):
    other = "sensitivity" if kind == "rates" else "rates"
    _reject_export(bundle, other)
    _verify(bundle, other, manifest=False, report=False)
    _rehash(bundle, other)
    _verify(bundle, other, manifest=True, report=False)


@pytest.mark.parametrize("source", SOURCE_FILES)
def test_every_source_is_bound_to_exact_bytes_even_with_unchanged_json(bundle, kind, source):
    path = bundle / SOURCE_FILES[source]
    path.write_bytes(path.read_bytes() + b"\n")
    _reject_export(bundle, kind)
    if source == "dataset" or source.endswith("_plan"):
        # Plans and evidence bind the dataset; each grid binds its own plan.
        _rehash(bundle, kind)
        with pytest.raises(ValueError):
            review.verify_label_review(bundle, kind=kind)
    else:
        # These are still valid inputs. Their hashes in the report are stale.
        _verify(bundle, kind, manifest=False, report=False)
        _rehash(bundle, kind)
        _verify(bundle, kind, manifest=True, report=False)


@pytest.mark.parametrize("source", SOURCE_FILES)
def test_rehashed_report_must_bind_each_source_individually(bundle, kind, source):
    # Keep the six inputs valid so their internal cross-checks cannot be the
    # reason a false report binding gets rejected.
    path = bundle / "report.json"
    report = json.loads(path.read_bytes())
    reference = report["reference_report"] if kind == "rates" else report
    reference["sources"][source + "_sha256"] = "0" * 64
    path.write_bytes(_json_bytes(report))
    _rehash(bundle, kind)
    _reject_export(bundle, kind)
    _verify(bundle, kind, manifest=True, report=False)


@pytest.mark.parametrize("source", SOURCE_FILES)
@pytest.mark.parametrize("raw", [b"", b"\xff"], ids=["empty", "malformed"])
def test_invalid_sources_cannot_be_reported_as_ordinary_mismatches(bundle, kind, source, raw):
    (bundle / SOURCE_FILES[source]).write_bytes(raw)
    _rehash(bundle, kind)
    _reject_export(bundle, kind)
    with pytest.raises(ValueError):
        review.verify_label_review(bundle, kind=kind)


@pytest.mark.parametrize("source", ["baseline_plan", "candidate_outcomes", "evidence"])
def test_rehashed_inputs_still_require_valid_trial_and_review_semantics(bundle, kind, source):
    path = bundle / SOURCE_FILES[source]
    document = json.loads(path.read_bytes())
    if source == "baseline_plan":
        document["threshold"] = .5  # Valid individually; inconsistent across systems.
        grid_path = bundle / "baseline-outcomes.json"
        grid = json.loads(grid_path.read_bytes())
        grid["plan_sha256"] = _sha(_json_bytes(document))
        grid_path.write_bytes(_json_bytes(grid))
    elif source == "candidate_outcomes":
        document["outcomes"][0]["score"] = True
    else:
        document["records"][0]["judgments"] = ["fraud", "unsupported"]
    path.write_bytes(_json_bytes(document))
    _rehash(bundle, kind)
    _reject_export(bundle, kind)
    with pytest.raises(ValueError):
        review.verify_label_review(bundle, kind=kind)


@pytest.mark.parametrize("name", ["report.json", "manifest.json"])
@pytest.mark.parametrize("mutation", ["empty", "malformed", "noncanonical", "numeric-type"])
def test_bounded_mismatch_is_not_an_error_or_a_repair(bundle, kind, name, mutation):
    path = bundle / name
    raw = path.read_bytes()
    if mutation == "empty":
        raw = b""
    elif mutation == "malformed":
        raw = b'{"PRIVATE-content":\xff'
    elif mutation == "noncanonical":
        raw = raw.rstrip(b"\n")
    else:
        document = json.loads(raw)
        if name == "manifest.json":
            document["contains_private_source"] = 1
        else:
            document["analysis"]["records"] = 2.0
        # Parsed Python values compare equal despite the different JSON types.
        assert document == json.loads(raw)
        raw = _json_bytes(document)
    path.write_bytes(raw)
    if name == "report.json":
        _reject_export(bundle, kind)
        _verify(bundle, kind, manifest=False, report=False)
        _rehash(bundle, kind)
        _verify(bundle, kind, manifest=True, report=False)
    else:
        _verify(bundle, kind, manifest=False, report=True)


@pytest.mark.parametrize("mutation", ["bytes", "sha256", "limitations", "extra"])
def test_manifest_must_be_the_exact_expected_document(bundle, kind, mutation):
    path = bundle / "manifest.json"
    manifest = json.loads(path.read_bytes())
    if mutation == "bytes":
        manifest["files"]["evidence.json"]["bytes"] += 1
    elif mutation == "sha256":
        manifest["files"]["dataset.jsonl"]["sha256"] = "0" * 64
    elif mutation == "limitations":
        manifest["limitations"].pop()
    else:
        manifest["original_path"] = "PRIVATE-location"
    path.write_bytes(_json_bytes(manifest))
    _verify(bundle, kind, manifest=False, report=True)


@pytest.mark.parametrize("mutation", ["counts", "calculation"])
def test_rehashed_report_cannot_supply_counts_or_override_calculation(bundle, kind, mutation):
    path = bundle / "report.json"
    report = json.loads(path.read_bytes())
    if mutation == "counts":
        reference = report["reference_report"] if kind == "rates" else report
        reference["analysis"].update(records=99, trials_per_record=17)
    elif kind == "rates":
        report["analysis"]["metrics"]["false_positive_response"]["original"]["numerator"] += 1
    else:
        report["analysis"]["observed"]["correct"]["lower"] -= 1
    path.write_bytes(_json_bytes(report))
    _rehash(bundle, kind)
    _reject_export(bundle, kind)
    _verify(bundle, kind, manifest=True, report=False)


def test_consistent_rewrite_can_pass_but_source_hashes_alone_cannot(bundle, kind):
    evidence = bundle / "evidence.json"
    document = json.loads(evidence.read_bytes())
    document["records"][0]["judgments"] = ["fraud", "fraud"]
    evidence.write_bytes(_json_bytes(document))

    # Make every digest current while retaining the old review conclusions.
    path = bundle / "report.json"
    stale = json.loads(path.read_bytes())
    reference = stale["reference_report"] if kind == "rates" else stale
    reference["sources"]["evidence_sha256"] = _sha(evidence.read_bytes())
    path.write_bytes(_json_bytes(stale))
    _rehash(bundle, kind)
    _reject_export(bundle, kind)
    _verify(bundle, kind, manifest=True, report=False)

    # A real recalculation restores consistency, not authenticity.
    rewritten = PRODUCERS[kind](*(bundle / name for name in SOURCE_FILES.values()))
    assert rewritten["analysis"] != stale["analysis"]
    path.write_bytes(_json_bytes(rewritten))
    _verify(bundle, kind, manifest=False, report=True)
    _rehash(bundle, kind)
    _verify(bundle, kind, manifest=True, report=True)
