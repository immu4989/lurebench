"""Keep the offline uv profile checks mandatory in the Python CI matrix."""

import re
from pathlib import Path

CI = Path(__file__).resolve().parents[1] / ".github/workflows/ci.yml"


def test_dependency_profile_runs_with_pinned_uv_and_isolated_policy_python():
    source = CI.read_text(encoding="utf-8")
    # Only the test job's setup counts; other jobs also pin uv.
    job = re.split(r"^  \S", source.split("\n  test:\n", 1)[1], maxsplit=1, flags=re.M)[0]
    steps = job.split("\n      - ")
    (setup,) = [step for step in steps if step.startswith("uses: astral-sh/setup-uv@")]
    policy_name = "name: Verify explicit pip security policy\n"
    (policy,) = [step for step in steps if step.startswith(policy_name)]
    assert steps.index(setup) < steps.index(policy)
    assert '          version: "0.12.3"\n' in setup
    assert "--with packaging==26.3" in policy
    assert "if:" not in policy and "continue-on-error" not in policy and "||" not in policy

    # A missing opt-in would turn the integration tests into successful skips.
    assert [line.strip() for line in policy.splitlines()[-4:]] == [
        'profile_uv="$(command -v uv)"',
        '[[ "$profile_uv" == /* && -x "$profile_uv" ]]',
        'LURE_PROFILE_UV="$profile_uv" LURE_PROFILE_PIP="$policy_python" \\',
        '"$policy_python" -I -m pytest -q tests/test_dependency_profile_uv.py',
    ]
