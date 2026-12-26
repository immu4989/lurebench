"""Offline contract checks for candidate-minus-baseline referral changes."""

import json

import pytest

from lurebench import cli
from lurebench.referral_shift import referral_shift


def _group(population, sample=0, confirmed=0, unresolved=0):
    return dict(population=population, sample=sample, confirmed=confirmed, unresolved=unresolved)


def test_census_keeps_unresolved_in_both_tails_even_at_equal_referral_volume():
    report = referral_shift(_group(10, 10, 7, 1), _group(10, 10, 2, 1), both=25, neither=955)
    assert report == {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": 9500,
        "tail_confidence_bps": 9875,
        "coverage_floor_bps": 9500,
        "both": 25,
        "neither": 955,
        "processed": 1000,
        "changed": 20,
        "added": {**_group(10, 10, 7, 1), "fraud": {"low": 7, "high": 8}},
        "removed": {**_group(10, 10, 2, 1), "fraud": {"low": 2, "high": 3}},
        "delta": {
            "referrals": 0,
            "fraud_referred": {"low": 4, "high": 6},
            "legitimate_referred": {"low": -6, "high": -4},
            "missed_fraud": {"low": -6, "high": -4},
        },
    }


def test_unequal_samples_and_reversing_the_policies():
    # At 9000 bps per tail, the upper totals for 4 and 2 possible events
    # in five of ten are 9 and 6. A clean triple in six gives an upper of 2.
    added, removed = _group(10, 5, 3, 1), _group(6, 3)
    report = referral_shift(added, removed, both=0, neither=0, confidence_bps=6000)
    assert report["processed"] == report["changed"] == 16
    assert report["added"]["fraud"] == {"low": 4, "high": 9}
    assert report["removed"]["fraud"] == {"low": 0, "high": 2}
    assert report["delta"] == {
        "referrals": 4,
        "fraud_referred": {"low": 2, "high": 9},
        "legitimate_referred": {"low": -5, "high": 2},
        "missed_fraud": {"low": -9, "high": -2},
    }
    reverse = referral_shift(removed, added, both=0, neither=0, confidence_bps=6000)
    assert reverse["delta"] == {
        "referrals": -4,
        "fraud_referred": {"low": -9, "high": -2},
        "legitimate_referred": {"low": -2, "high": 5},
        "missed_fraud": {"low": 2, "high": 9},
    }


@pytest.mark.parametrize("confidence,tail,floor,low,high", [
    (9500, 9875, 9500, 2, 238),
    (9501, 9876, 9504, 1, 239),
])
@pytest.mark.parametrize("removed", [_group(0), _group(7), _group(7, 7, 3)])
def test_exact_cutoff_in_both_tails_without_reassigning_unused_error(
    confidence, tail, floor, low, high, removed,
):
    # Two possible fraud and two possible benign. At 239 of either label,
    # P(X <= 2) = P(draw the exception) = 3/240 = 125 bps. Exclude equality.
    result = referral_shift(
        _group(240, 3, 1, 1), removed, both=0, neither=0, confidence_bps=confidence,
    )
    assert result["confidence_bps"] == confidence
    assert result["tail_confidence_bps"] == tail
    assert result["coverage_floor_bps"] == floor
    assert result["added"]["fraud"] == {"low": low, "high": high}


@pytest.mark.parametrize("removed", [_group(9), _group(9, 5, 0, 5)])
def test_unsampled_and_fully_unresolved_allow_either_label_for_every_case(removed):
    result = referral_shift(_group(4), removed, both=1, neither=2)
    assert result["added"]["fraud"] == {"low": 0, "high": 4}
    assert result["removed"]["fraud"] == {"low": 0, "high": 9}
    assert result["delta"] == {
        "referrals": -5,
        "fraud_referred": {"low": -9, "high": 4},
        "legitimate_referred": {"low": -9, "high": 4},
        "missed_fraud": {"low": -4, "high": 9},
    }


@pytest.mark.parametrize("both,neither", [(0, 1), (1_000_000, 0), (0, 1_000_000)])
def test_no_changes_on_a_nonempty_cohort(both, neither):
    result = referral_shift(_group(0), _group(0), both=both, neither=neither, confidence_bps=1)
    assert result["processed"] == both + neither
    assert result["changed"] == 0
    assert result["tail_confidence_bps"] == 7501
    assert result["coverage_floor_bps"] == 4
    zero = {"low": 0, "high": 0}
    assert result["added"]["fraud"] == result["removed"]["fraud"] == zero
    assert result["delta"] == {
        "referrals": 0, "fraud_referred": zero, "legitimate_referred": zero, "missed_fraud": zero,
    }


def test_inclusive_limits_and_resolved_census():
    report = referral_shift(
        _group(1000, 1000, 1000), _group(1000, 1000), both=1, neither=997_999, confidence_bps=9996,
    )
    assert report["changed"] == 2000
    assert report["processed"] == 1_000_000
    assert report["tail_confidence_bps"] == 9999
    assert report["coverage_floor_bps"] == 9996
    assert report["delta"]["fraud_referred"] == {"low": 1000, "high": 1000}


def test_unchanged_counts_are_required_keyword_arguments():
    with pytest.raises(TypeError):
        referral_shift(_group(1), _group(0), 0, 0)
    with pytest.raises(TypeError):
        referral_shift(_group(1), _group(0), both=0)
    with pytest.raises(TypeError):
        referral_shift(_group(1), _group(0), neither=0)


def _reject_either_group(bad):
    with pytest.raises(ValueError):
        referral_shift(bad, _group(5, 1), both=2, neither=3)
    with pytest.raises(ValueError):
        referral_shift(_group(5, 1), bad, both=2, neither=3)


def test_group_must_be_a_dict_with_exactly_the_four_fields():
    group = _group(5, 1)
    for bad in (None, list(group.items()), {**group, "confidence_bps": 9500}, {**group, "id": 1}):
        _reject_either_group(bad)
    for field in group:
        _reject_either_group({k: v for k, v in group.items() if k != field})


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("bad", [True, False, _IntSubclass(1), 1.0, "1", None])
def test_every_count_and_confidence_requires_a_plain_int(bad):
    # A plain 1 would be valid in every position.
    group = _group(5, 1)
    for field in group:
        _reject_either_group({**group, field: bad})
    kwargs = dict(both=2, neither=3, confidence_bps=9500)
    for field in kwargs:
        with pytest.raises(ValueError):
            referral_shift(group, _group(0), **{**kwargs, field: bad})


@pytest.mark.parametrize("bad", [
    _group(-1), _group(1001), _group(0, 1), _group(5, -1), _group(5, 6),
    _group(5, 0, 1), _group(5, 0, 0, 1), _group(5, 3, -1, 1), _group(5, 3, 1, -1),
    _group(5, 3, 4), _group(5, 3, 0, 4), _group(5, 3, 2, 2),
])
def test_invalid_group_counts(bad):
    _reject_either_group(bad)


@pytest.mark.parametrize("both,neither", [
    (-1, 3), (3, -1), (1_000_001, 0), (0, 1_000_001), (1, 998_000),
])
def test_invalid_unchanged_counts_or_combined_total(both, neither):
    with pytest.raises(ValueError):
        referral_shift(_group(1000), _group(1000), both=both, neither=neither)


def test_empty_cohort_is_invalid():
    with pytest.raises(ValueError):
        referral_shift(_group(0), _group(0), both=0, neither=0)


@pytest.mark.parametrize("confidence", [-1, 0, 9997, 10_000])
def test_invalid_confidence_even_without_changes(confidence):
    with pytest.raises(ValueError):
        referral_shift(_group(0), _group(0), both=1, neither=0, confidence_bps=confidence)


_BOTH = ["--both", "25"]
_NEITHER = ["--neither", "955"]
_ADDED = ["--added", "10", "10", "7", "1"]
_REMOVED = ["--removed", "10", "10", "2", "1"]
_EXAMPLE = [*_BOTH, *_NEITHER, *_ADDED, *_REMOVED]


def _run_cli(capsys, flags, expected=0):
    try:
        status = cli.main(["referral-shift", *flags])
    except SystemExit as exc:  # argparse errors and --help
        status = exc.code
    out, err = capsys.readouterr()
    assert status == expected, (flags, err)
    if expected:
        assert out == ""
        assert err.strip()
        assert "Traceback" not in err
    else:
        assert err == ""
    return out


@pytest.mark.parametrize("extra", [[], ["--confidence-bps", "9500"]])
def test_cli_example_with_default_and_explicit_confidence(capsys, extra):
    result = json.loads(_run_cli(capsys, [*_EXAMPLE, *extra]))
    assert result == referral_shift(
        _group(10, 10, 7, 1), _group(10, 10, 2, 1), both=25, neither=955,
    )


def test_cli_custom_confidence_and_unsampled_removals(capsys):
    flags = [
        "--removed", "7", "0", "0", "0", "--added", "240", "3", "1", "1",
        "--both", "0", "--neither", "0", "--confidence-bps=9501",
    ]
    assert json.loads(_run_cli(capsys, flags)) == referral_shift(
        _group(240, 3, 1, 1), _group(7), both=0, neither=0, confidence_bps=9501,
    )


@pytest.mark.parametrize("flag", [_BOTH, _NEITHER, _ADDED, _REMOVED])
def test_cli_requires_each_count_flag_exactly_once(capsys, flag):
    start = _EXAMPLE.index(flag[0])
    _run_cli(capsys, [*_EXAMPLE[:start], *_EXAMPLE[start + len(flag):]], 2)
    _run_cli(capsys, [*_EXAMPLE, *flag], 2)


@pytest.mark.parametrize("flags", [
    [*_BOTH, *_NEITHER, *_ADDED[:-1], *_REMOVED],
    [*_EXAMPLE, "0"],
    [*_EXAMPLE, "--confidence-bps", "9500", "--confidence-bps=9500"],
    [*_EXAMPLE, "--confidence-bp", "9500"],
    [*_EXAMPLE, "--confidence-bps", "9997"],
    [*_EXAMPLE, "--confidence-bps", "0"],
    [*_EXAMPLE, "--confidence-bps", "True"],
    ["--both", "-1", *_NEITHER, *_ADDED, *_REMOVED],
    [*_BOTH, "--neither", "1000000", *_ADDED, *_REMOVED],
    [*_BOTH, *_NEITHER, "--added", "1001", "0", "0", "0", *_REMOVED],
    [*_BOTH, *_NEITHER, "--added", "3", "2", "1.0", "0", *_REMOVED],
    [*_BOTH, *_NEITHER, *_ADDED, "--removed", "5", "3", "2", "2"],
])
def test_cli_rejects_invalid_flags_and_counts_without_a_report(capsys, flags):
    _run_cli(capsys, flags, 2)


def test_cli_help_identifies_the_directions_and_sampling_design(capsys):
    help_text = " ".join(_run_cli(capsys, ["--help"]).lower().split()).replace("- ", "-")
    assert "candidate minus baseline" in help_text
    assert "candidate-only" in help_text
    assert "baseline-only" in help_text
    assert "simple random sample without replacement" in help_text
