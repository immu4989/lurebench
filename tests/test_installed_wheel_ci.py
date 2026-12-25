"""Require build-to-install byte comparison before any installed CLI is run."""

import textwrap
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_ci_checks_one_fresh_wheel_against_prior_locked_build():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["name"]
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    marker = "      - name: Verify installed authority CLI outside the checkout\n"
    assert ci.count(marker) == 1
    before, after = ci.split(marker)
    assert (
        'scripts/build_locked.py --work-dir "${{ runner.temp }}/locked-build" --out-dir dist'
        in " ".join(before.split())
    )
    script = textwrap.dedent(after.split("        run: |\n", 1)[1].split("\n\n", 1)[0])
    setup, smoke = script.split('cd "$mandate_smoke_root"', 1)
    assert "check_installed_mandate.py" in smoke
    assert "continue-on-error" not in setup and "||" not in setup
    ordered = [
        "wheels=(dist/*.whl)",
        '[[ ${#wheels[@]} == 1 && -f "${wheels[0]}" ]]',
        'wheel_pin="$(jq -er --arg filename "${wheels[0]##*/}"',
        'select(.format == "lure-locked-build-v1" and .status == "complete"',
        f'and .package == "{project}")',
        ".artifacts[$filename].sha256",
        '"$RUNNER_TEMP/locked-build/build-record.json"',
        'uv pip install --offline --no-deps --target '
        '"$mandate_smoke_root/installed" "${wheels[0]}"',
        "-B -I -S scripts/check_installed_wheel.py",
        '--wheel "${wheels[0]}" --expected-sha256 "$wheel_pin" --package ' + project,
        '--root "$GITHUB_WORKSPACE" --site-packages "$mandate_smoke_root/installed"',
    ]
    if project == "lurescope":
        ordered.append('--data-root "$mandate_smoke_root/installed"')
    for required in ordered:
        assert required in setup, required
        setup = setup.split(required, 1)[1]
