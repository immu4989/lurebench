import importlib.util
from pathlib import Path
from zipfile import ZipFile

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts/check_mandate_wheel.py"
SPEC = importlib.util.spec_from_file_location("mandate_wheel_contract", SCRIPT)
contract = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(contract)


@pytest.fixture(params=["lurebench", "lurescope"])
def source_and_members(tmp_path, request):
    package = request.param
    root = tmp_path / "source"
    source = {
        f"{package}/mandate.py": b"# code\n",
        "spec/luremandate-plan-v1.schema.json": b'{"schema":true}\n',
        "conformance/luremandate-v1/verification.json": b'{"evidence":true}\n',
    }
    if package == "lurebench":
        source["spec/external-predictions-v1.schema.json"] = b'{"predictions":true}\n'
        source["spec/inspect-probability-profile-v1.schema.json"] = b'{"inspect":true}\n'
        for name in ("request", "response", "private-plan"):
            source[f"spec/label-withheld-{name}-v1.schema.json"] = b'{"handoff":true}\n'
        for name in ("plan", "outcomes", "report"):
            source[f"spec/trial-{name}-v1.schema.json"] = b'{"trials":true}\n'
        source["spec/detector-uncertainty-v1.schema.json"] = b'{"uncertainty":true}\n'
        source["spec/decision-policy-v3.schema.json"] = b'{"binding":true}\n'
        source["spec/lureeval-receipt-v1.schema.json"] = b'{"receipt":true}\n'
        source["conformance/lureeval-v1/suite.json"] = b'{"suite":true}\n'
    members = {}
    for relative, payload in source.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        if relative.startswith(package + "/"):
            destination = relative
        elif package == "lurebench":
            destination = (
                f"lurebench/{relative}"
                if relative.startswith("spec/")
                else relative.replace("conformance/", "lurebench/conformance_data/", 1)
            )
        else:
            destination = f"lurescope-0.0.0.data/data/share/lurescope/{relative}"
        members[destination] = payload
    return package, root, members


def wheel_at(path, members):
    with ZipFile(path, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return path


def test_exact_code_schema_and_corpus_are_required(tmp_path, source_and_members):
    package, root, members = source_and_members
    wheel = wheel_at(tmp_path / "package.whl", members)
    assert contract.verify(wheel, root, package) == (15 if package == "lurebench" else 3)


def test_nested_python_modules_must_ship_exactly(tmp_path, source_and_members):
    package, root, members = source_and_members
    relative = f"{package}/detectors/nested.py"
    source = root / relative
    source.parent.mkdir()
    source.write_bytes(b"# nested detector\n")
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", members), root, package)
    members[relative] = b"# old nested detector\n"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", members), root, package)
    members[relative] = source.read_bytes()
    assert contract.verify(wheel_at(tmp_path / "complete.whl", members), root, package) == (
        16 if package == "lurebench" else 4
    )


@pytest.mark.parametrize("source_and_members", ["lurebench"], indirect=True)
@pytest.mark.parametrize("schema", [
    "detector-uncertainty-v1", "decision-policy-v3", "external-predictions-v1", "lureeval-receipt-v1",
    "inspect-probability-profile-v1",
    "trial-plan-v1", "trial-outcomes-v1", "trial-report-v1",
    "label-withheld-request-v1", "label-withheld-response-v1", "label-withheld-private-plan-v1",
])
def test_additional_schema_is_required_and_exact(tmp_path, source_and_members, schema):
    package, root, members = source_and_members
    name = f"lurebench/spec/{schema}.schema.json"
    del members[name]
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", members), root, package)
    members[name] = b"{}"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", members), root, package)


@pytest.mark.parametrize("source_and_members", ["lurebench"], indirect=True)
def test_lureeval_suite_is_required_and_exact(tmp_path, source_and_members):
    package, root, members = source_and_members
    name = "lurebench/conformance_data/lureeval-v1/suite.json"
    del members[name]
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", members), root, package)
    members[name] = b"{}"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", members), root, package)


@pytest.mark.parametrize("kind", ["code", "schema", "corpus"])
def test_missing_artifact_is_rejected(tmp_path, source_and_members, kind):
    package, root, members = source_and_members
    index = {"code": 0, "schema": 1, "corpus": 2}[kind]
    del members[list(members)[index]]
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "package.whl", members), root, package)


def test_stale_bytes_are_rejected(tmp_path, source_and_members):
    package, root, members = source_and_members
    members[next(iter(members))] += b"# stale"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "package.whl", members), root, package)


def test_duplicate_zip_entries_are_rejected(tmp_path, source_and_members):
    package, root, members = source_and_members
    wheel = wheel_at(tmp_path / "package.whl", members)
    name = next(iter(members))
    with ZipFile(wheel, "a") as archive, pytest.warns(UserWarning, match="Duplicate"):
        archive.writestr(name, members[name])
    with pytest.raises(ValueError, match="duplicate"):
        contract.verify(wheel, root, package)


def test_cli_reports_corrupt_archive_without_traceback(tmp_path, capsys):
    wheel = tmp_path / "broken.whl"
    wheel.write_bytes(b"not a zip")
    with pytest.raises(SystemExit) as raised:
        contract.main([str(wheel), "--package", "lurebench"])
    assert raised.value.code == 1
    assert "wheel authority contract failed" in capsys.readouterr().err
