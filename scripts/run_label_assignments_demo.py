"""Exercise separate reviewer packets with synthetic text and scripted decisions.

No models, external data, reviewer identities or network. Tokens and dispatch
order change each run; the five decisions and reconstructed evidence do not.
"""

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lurebench.label_assignments import (  # noqa: E402
    merge_label_responses,
    prepare_label_assignments,
    verify_label_responses,
)
from lurebench.label_evidence import load_label_evidence  # noqa: E402
from lurebench.local_io import read_regular_file  # noqa: E402
from lurebench.predictions import _json_bytes, _write_new  # noqa: E402
from lurebench.schema import Lure  # noqa: E402


def run(output):
    output = Path(output)
    if output.parent.is_symlink():
        raise ValueError("unsafe demo parent")
    output.mkdir(mode=0o700)
    pairs = (
        ["benign", "benign"], ["fraud", "fraud"], ["fraud", "benign"],
        ["uncertain", "benign"], ["unreviewed", "fraud"],
    )
    dataset = output / "synthetic.jsonl"
    # IDs, stored labels, text and outcomes are artificial. These illustrative
    # judgments are not inferred from the messages or predictions.
    cases = [Lure(id=f"coordinator-{i}", text=f"Library notice {i}: see the printed timetable.",
                  label=i % 2, source="human", typology="phishing" if i % 2 else "benign",
                  meta={"synthetic": True}) for i in range(len(pairs))]
    _write_new(dataset, b"".join(_json_bytes(case.to_dict()) for case in cases))
    packets = output / "packets"
    dispatch = prepare_label_assignments(
        dataset, packets, reviewers=["synthetic-one", "synthetic-two"],
        rubric="example-v1", include_private_source=True,
    )
    _write_new(output / "dispatch.json", _json_bytes(dispatch))
    responses = []

    def load(name):
        return json.loads(read_regular_file(packets / name, maximum=16 * 1024 * 1024, private=True))

    for column, slot in enumerate(("first", "second")):
        assignment = load(f"{slot}.json")
        template = load(f"{slot}-response.json")
        scripted = {case.text: pair[column] for case, pair in zip(cases, pairs, strict=True)}
        by_token = {r["token"]: scripted[r["text"]] for r in assignment["records"]}
        for row in template["records"]:
            row["judgment"] = by_token[row["token"]]
        template["records"].reverse()
        reply = output / f"{slot}-completed.json"
        _write_new(reply, _json_bytes(template))
        responses.append(reply)

    plan = packets / "coordinator.json"
    options = {"expected_coordinator_sha256": dispatch["coordinator_sha256"]}
    destination = output / "evidence.json"
    result = merge_label_responses(dataset, plan, *responses, destination, **options)
    verified = verify_label_responses(dataset, plan, *responses, destination, **options)
    document = load_label_evidence(dataset, destination)["document"]
    if (result != verified or not verified["matches_replay"]
            or [row["judgments"] for row in document["records"]] != list(pairs)):
        raise ValueError("synthetic response reconstruction failed")
    try:
        verify_label_responses(dataset, plan, *reversed(responses), destination, **options)
    except ValueError:
        pass
    else:
        raise ValueError("wrong-slot responses unexpectedly accepted")
    _write_new(output / "merge.json", _json_bytes(result))
    return {
        "synthetic": True, "scripted_answers": True, "provider_calls": 0,
        "records": len(pairs), "matches_replay": True, "swapped_responses_rejected": True,
        "coverage": {k: v for k, v in result["coverage"].items() if k != "pairs"},
        "warning": "These are scripted examples, not independent review or detector results.",
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid demo arguments; see --help.\n")


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.out), indent=2))
    except (OSError, TypeError, ValueError, RuntimeError):
        parser.exit(2, "Synthetic assignment demo failed. A partial private directory may remain.\n")


if __name__ == "__main__":
    main()
