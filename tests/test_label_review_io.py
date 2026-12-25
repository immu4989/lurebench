"""Filesystem boundaries for private label review, using only synthetic studies."""

import os
import stat

import pytest

from lurebench import label_review as review
from lurebench.label_rates import write_label_rates
from lurebench.label_sensitivity import SOURCE_NAMES, write_label_sensitivity
from scripts.run_label_rates_demo import run

KIB = 1024
MIB = 1024 * KIB
CAPS = {
    "dataset.jsonl": 64 * MIB,
    "baseline-plan.json": 64 * KIB,
    "baseline-outcomes.json": 16 * MIB,
    "candidate-plan.json": 64 * KIB,
    "candidate-outcomes.json": 16 * MIB,
    "evidence.json": 16 * MIB,
    "report.json": 16 * MIB,
    "manifest.json": 16 * KIB,
}


@pytest.fixture(params=["sensitivity", "rates"])
def kind(request):
    return request.param


@pytest.fixture
def inputs(tmp_path, kind):
    source = tmp_path / "source"
    demo = run(source)
    paths = tuple(source / demo["sources"][name] for name in SOURCE_NAMES)
    report = source / demo["report"]
    if kind == "sensitivity":
        report = source / "sensitivity.json"
        write_label_sensitivity(*paths, report)
    return (*paths, report)


def export(inputs, root, kind):
    return review.export_label_review(*inputs, root, kind=kind, include_private_source=True)


@pytest.fixture
def bundle(inputs, tmp_path, kind):
    root = tmp_path / "bundle"
    export(inputs, root, kind)
    return root


def assert_private(root):
    assert stat.S_ISDIR(root.lstat().st_mode)
    if os.name == "posix":
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
    for child in root.iterdir():
        assert stat.S_ISREG(child.lstat().st_mode)
        if os.name == "posix":
            assert stat.S_IMODE(child.stat().st_mode) == 0o600


def test_fixed_private_layout_even_under_permissive_umask(inputs, tmp_path, kind):
    root = tmp_path / "bundle"
    previous = os.umask(0)
    try:
        export(inputs, root, kind)
    finally:
        os.umask(previous)
    assert {p.name for p in root.iterdir()} == set(CAPS)
    assert_private(root)
    for name, source in zip(tuple(CAPS)[:-1], inputs, strict=True):
        assert (root / name).read_bytes() == source.read_bytes()


@pytest.mark.parametrize("change", ["extra", "missing", "directory", "symlink"])
def test_reject_ambiguous_layout(bundle, kind, tmp_path, change):
    path = bundle / "evidence.json"
    if change == "extra":
        (bundle / ".extra").touch()
    else:
        retained = path.rename(tmp_path / "retained")
        if change == "directory":
            path.mkdir(mode=0o700)
        elif change == "symlink":
            path.symlink_to(retained)
    with pytest.raises(ValueError):
        review.verify_label_review(bundle, kind=kind)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="requires FIFO support")
def test_reject_nonregular_result(bundle, kind, tmp_path):
    path = bundle / "manifest.json"
    path.rename(tmp_path / "retained")
    os.mkfifo(path, 0o600)
    with pytest.raises(ValueError, match="regular"):
        review.verify_label_review(bundle, kind=kind)


def test_reject_symlink_root_and_parent(bundle, inputs, kind, tmp_path):
    alias = tmp_path / "alias"
    alias.symlink_to(bundle, target_is_directory=True)
    parent = tmp_path / "linked-parent"
    parent.symlink_to(tmp_path, target_is_directory=True)
    for root in (alias, parent / bundle.name):
        with pytest.raises(ValueError):
            review.verify_label_review(root, kind=kind)
    with pytest.raises(ValueError):
        export(inputs, parent / "new", kind)
    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("index", [0, -1], ids=["dataset", "report"])
def test_export_never_follows_input_symlinks(inputs, tmp_path, kind, index):
    alias = tmp_path / "alias"
    alias.symlink_to(inputs[index])
    paths = list(inputs)
    paths[index] = alias
    with pytest.raises(ValueError):
        export(paths, tmp_path / "bundle", kind)
    assert not (tmp_path / "bundle").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX private mode bits")
@pytest.mark.parametrize("name,mode", [
    (".", 0o710), (".", 0o701), ("dataset.jsonl", 0o640),
    ("report.json", 0o604), ("manifest.json", 0o620),
])
def test_reject_group_or_world_access(bundle, kind, name, mode):
    path = bundle / name
    if name in {"report.json", "manifest.json"}:
        path.write_bytes(b"")  # Even an empty result must pass the privacy check.
    path.chmod(mode)
    with pytest.raises(ValueError):
        review.verify_label_review(bundle, kind=kind)
    assert stat.S_IMODE(path.stat().st_mode) == mode


def test_layout_checked_again_before_capture_returns(bundle, kind, monkeypatch):
    read = review.read_regular_file
    extra = bundle / ".late"

    def add_entry(path, **kwargs):
        result = read(path, **kwargs)
        if path.parent == bundle and not extra.exists():
            extra.touch()
        return result

    monkeypatch.setattr(review, "read_regular_file", add_entry)
    with pytest.raises(ValueError):
        review._capture(bundle, kind)
    assert extra.exists()


def test_exact_read_limits_on_originals_and_bundle(inputs, tmp_path, kind, monkeypatch):
    root = tmp_path / "bundle"
    read = review.read_regular_file
    limits = {}

    def record_limit(path, **kwargs):
        limits.setdefault(path, set()).add(kwargs["maximum"])
        return read(path, **kwargs)

    monkeypatch.setattr(review, "read_regular_file", record_limit)
    export(inputs, root, kind)
    review.verify_label_review(root, kind=kind)
    for source, cap in zip(inputs, tuple(CAPS.values())[:-1], strict=True):
        assert limits[source] == {cap}
    for name, cap in CAPS.items():
        assert limits[root / name] == {cap}


@pytest.mark.parametrize("name,cap", CAPS.items())
def test_capture_rejects_one_byte_over_limit(bundle, kind, inputs, tmp_path, name, cap):
    # Sparse extension tests the actual limits without constructing giant JSON payloads.
    with (bundle / name).open("r+b") as stream:
        stream.truncate(cap + 1)
    with pytest.raises(ValueError, match="bounded size"):
        review.verify_label_review(bundle, kind=kind)
    if name != "manifest.json":
        source = inputs[review.FILES.index(name)]
        with source.open("r+b") as stream:
            stream.truncate(cap + 1)
        with pytest.raises(ValueError, match="bounded size"):
            export(inputs, tmp_path / "new", kind)
        assert not (tmp_path / "new").exists()


def test_output_must_be_new_in_existing_parent(inputs, tmp_path, kind, bundle):
    root = tmp_path / "existing"
    root.mkdir(mode=0o700)
    retained = tmp_path / "retained"
    retained.write_bytes(b"original")
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "absent")

    def snapshot():
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in bundle.iterdir()}

    before = snapshot()
    for target in (root, retained, dangling, bundle):
        with pytest.raises(FileExistsError):
            export(inputs, target, kind)
    assert snapshot() == before
    assert not list(root.iterdir())
    assert retained.read_bytes() == b"original"
    assert dangling.is_symlink() and not dangling.exists()
    with pytest.raises(FileNotFoundError):
        export(inputs, tmp_path / "missing" / "output", kind)
    assert not (tmp_path / "missing").exists()


def change_after_replay(monkeypatch, path):
    reconstruct = review._reconstruct
    changed = path.read_bytes().rstrip() + b" "  # Same size, equivalent JSON, different bytes.

    def replace(raw, kind):
        result = reconstruct(raw, kind)
        path.write_bytes(changed)
        return result

    monkeypatch.setattr(review, "_reconstruct", replace)
    return changed


@pytest.mark.parametrize("name", review.FILES)
def test_export_rereads_originals_before_creating_root(inputs, kind, tmp_path, monkeypatch, name):
    path = inputs[review.FILES.index(name)]
    changed = change_after_replay(monkeypatch, path)
    root = tmp_path / "bundle"
    with pytest.raises(ValueError, match="changed"):
        export(inputs, root, kind)
    assert not root.exists()
    assert path.read_bytes() == changed


@pytest.mark.parametrize("name", ["evidence.json", "report.json", "manifest.json"])
def test_verify_recaptures_bundle_after_replay(bundle, kind, monkeypatch, name):
    path = bundle / name
    changed = change_after_replay(monkeypatch, path)
    with pytest.raises(ValueError, match="changed"):
        review.verify_label_review(bundle, kind=kind)
    assert path.read_bytes() == changed


def test_collision_before_manifest_leaves_private_partial(inputs, tmp_path, kind, monkeypatch):
    root = tmp_path / "bundle"
    write = review._write_new
    published = {}

    def collide(path, raw):
        if path.parent == root:
            assert path.name != "manifest.json"
            if len(published) == len(review.FILES) - 1:
                # Occupy the last data path between directory creation and publication.
                write(path, b"retained")
                published[path.name] = b"retained"
            else:
                published[path.name] = raw
        write(path, raw)

    monkeypatch.setattr(review, "_write_new", collide)
    with pytest.raises(FileExistsError):
        export(inputs, root, kind)
    assert_private(root)
    assert set(published) == set(review.FILES)
    assert {p.name: p.read_bytes() for p in root.iterdir()} == published
    with pytest.raises(ValueError):
        review.verify_label_review(root, kind=kind)


def test_export_rejects_self_consistent_substitution(inputs, tmp_path, kind, monkeypatch):
    # Produce a second genuine report and manifest with a different evidence binding.
    evidence = tmp_path / "other-evidence.json"
    evidence.write_bytes(inputs[-2].read_bytes().rstrip() + b" ")
    report = tmp_path / "other-report.json"
    produce = write_label_rates if kind == "rates" else write_label_sensitivity
    produce(*inputs[:-2], evidence, report)
    other = tmp_path / "other"
    export((*inputs[:-2], evidence, report), other, kind)
    assert report.read_bytes() != inputs[-1].read_bytes()

    root = tmp_path / "bundle"
    write = review._write_new

    def substitute(path, raw):
        if path.parent == root:
            raw = (other / path.name).read_bytes()
        write(path, raw)

    monkeypatch.setattr(review, "_write_new", substitute)
    with pytest.raises(ValueError):
        export(inputs, root, kind)
    assert (root / "evidence.json").read_bytes() == evidence.read_bytes()
    assert review.verify_label_review(root, kind=kind)["matches_replay"]


@pytest.mark.parametrize("invalid", [False, True], ids=["success", "failed-replay"])
def test_replay_staging_private_and_removed(bundle, kind, monkeypatch, invalid):
    write = review._write_new
    staged = set()

    def observe(path, raw):
        write(path, raw)
        assert path.parent != bundle
        assert_private(path.parent)
        staged.add(path.parent)

    monkeypatch.setattr(review, "_write_new", observe)
    if invalid:
        (bundle / "evidence.json").write_bytes(b"{}")
        with pytest.raises(ValueError):
            review.verify_label_review(bundle, kind=kind)
    else:
        assert review.verify_label_review(bundle, kind=kind)["matches_replay"]
    assert staged and all(not path.exists() for path in staged)
