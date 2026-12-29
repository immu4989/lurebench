"""Hand-worked payment follow-ups and strict grouped-transition validation."""

from collections import OrderedDict
from copy import deepcopy
from itertools import product

import pytest

from lurebench.payment_followup import payment_followup

MAX_CENTS = 100_000_000_000
SCHEMA = "lure-payment-changes-v1"
WIDE = ("unknown", "unknown", "unresolved")
SWITCH = ("referred", "not_referred", "unresolved")
NEW_MISS = ("referred", "not_referred", "fraud")
REMOVED_MISS = ("not_referred", "referred", "fraud")


def _row(before=WIDE, after=None, *, selected=True, n=1, cents=1):
    fields = ("baseline", "candidate", "label")
    return {
        "before": dict(zip(fields, before, strict=True)),
        "after": dict(zip(fields, before if after is None else after, strict=True)),
        "selected": selected,
        "payments": n,
        "usd_cents": cents,
    }


def _table(budget, *rows):
    return {"schema": SCHEMA, "budget": budget, "changes": list(rows)}


def _bounds(low, high, cents_low, cents_high):
    return {
        "payments": {"low": low, "high": high},
        "usd_cents": {"low": cents_low, "high": cents_high},
    }


def _assert_exact(actual, expected):
    # Numeric equality alone would also accept bool and float counts.
    assert type(actual) is type(expected)
    assert actual == expected
    if type(expected) is dict:
        for key, value in actual.items():
            assert type(key) is str
            _assert_exact(value, expected[key])


def test_actual_cents_first_plan_and_regrouped_cell_pins():
    # The 11-cent switch beats the two skipped width-two payments (4 and 5
    # cents). The actual plan removes at most 17 count units, not 18.
    data = _table(
        9,
        _row(n=3, cents=33),
        _row(SWITCH, NEW_MISS, cents=11),
        _row(after=("unknown", "unknown", "benign"), n=2, cents=31),
        _row(selected=False, n=2, cents=9),
        _row(after=NEW_MISS, cents=17),
        _row(REMOVED_MISS, selected=False, cents=1000),
        _row(after=("referred", "unknown", "unresolved"), n=2, cents=27),
    )
    original = deepcopy(data)
    # Canonical cells (payments/cents): WIDE starts at 10/117 and ends at
    # 5/42. Both completed groups coalesce into NEW_MISS at 2/28.
    expected = {
        "schema": "lure-payment-followup-v1",
        "budget": 9,
        "total": 12,
        "selected": 9,
        "completed": 2,
        "partial": 4,
        "unchanged": 3,
        "before_cells_sha256": "73d03ba7a49f467f6d4fb09082754ed1f0a4f261829925a9b0d469a33a499073",
        "after_cells_sha256": "9000600e39d5cdfe386c897af8d0af7dec3f32262fdb1cdcf0ef4add0eae66d5",
        "before": _bounds(-11, 10, -1117, -872),
        "after": _bounds(-4, 8, -1014, -903),
        "planned_reduction": {"payments": 17, "usd_cents": 227},
        "observed_reduction": {"payments": 9, "usd_cents": 134},
    }
    _assert_exact(payment_followup(data), expected)
    assert data == original
    _assert_exact(payment_followup(_table(9, *reversed(data["changes"]))), expected)


def test_partial_work_can_leave_all_or_none_of_the_uncertainty():
    # Confirming fraud alone leaves [-1, 1]. Equal decisions cancel even
    # with no label. The already known miss is not eligible for selection.
    report = payment_followup(_table(
        10_000,
        _row(after=("unknown", "unknown", "fraud"), cents=7),
        _row(after=("not_referred", "not_referred", "unresolved"), cents=13),
        _row(NEW_MISS, selected=False, cents=21),
    ))
    assert report["selected"] == report["partial"] == 2
    assert report["completed"] == report["unchanged"] == 0
    assert report["before"] == _bounds(-1, 3, 1, 41)
    assert report["after"] == _bounds(0, 2, 14, 28)
    assert report["planned_reduction"] == {"payments": 4, "usd_cents": 40}
    assert report["observed_reduction"] == {"payments": 2, "usd_cents": 26}


def test_positive_budget_with_no_informative_payments():
    data = _table(
        3,
        _row(("unknown", "unknown", "benign"), selected=False),
        _row(("referred", "referred", "unresolved"), selected=False),
        _row(REMOVED_MISS, selected=False, cents=17),
    )
    report = payment_followup(data)
    assert report["selected"] == report["unchanged"] == 0
    assert report["completed"] == report["partial"] == 0
    assert report["before"] == report["after"] == _bounds(-1, -1, -17, -17)
    assert report["planned_reduction"] == report["observed_reduction"] == {
        "payments": 0, "usd_cents": 0,
    }


@pytest.mark.parametrize("budget", [0, 10_000])
@pytest.mark.parametrize("cents", [10_000, 10_000 * MAX_CENTS])
def test_full_capacity_with_no_progress(budget, cents):
    row = _row(selected=bool(budget), n=10_000, cents=cents)
    report = payment_followup(_table(budget, row))
    assert report["total"] == 10_000
    assert report["selected"] == report["unchanged"] == budget
    assert report["completed"] == report["partial"] == 0
    assert report["before_cells_sha256"] == report["after_cells_sha256"]
    assert report["before"] == report["after"] == _bounds(-10_000, 10_000, -cents, cents)
    assert report["planned_reduction"] == {
        "payments": 2 * budget, "usd_cents": 2 * cents if budget else 0,
    }
    assert report["observed_reduction"] == {"payments": 0, "usd_cents": 0}


@pytest.mark.parametrize("before,after", [
    (("referred", "unknown", "fraud"), ("not_referred", "not_referred", "fraud")),
    (("not_referred", "unknown", "fraud"), ("unknown", "referred", "fraud")),
    (("unknown", "not_referred", "unresolved"), ("referred", "referred", "fraud")),
    (("unknown", "referred", "unresolved"), ("not_referred", "unknown", "benign")),
    (("unknown", "unknown", "fraud"), ("referred", "not_referred", "benign")),
    (("unknown", "unknown", "fraud"), ("referred", "not_referred", "unresolved")),
])
def test_filling_one_gap_cannot_excuse_replacing_or_erasing_a_known_fact(before, after):
    with pytest.raises(ValueError):
        payment_followup(_table(1, _row(before, after)))


@pytest.mark.parametrize("after", [
    ("referred", "unknown", "unresolved"),
    ("unknown", "not_referred", "unresolved"),
    ("unknown", "unknown", "fraud"),
    REMOVED_MISS,
])
def test_unselected_payments_cannot_move_even_without_a_change_in_width(after):
    with pytest.raises(ValueError):
        payment_followup(_table(0, _row(after=after, selected=False)))


@pytest.mark.parametrize("bad", [
    _table(0, _row()),
    _table(1, _row(n=2, cents=2)),
    _table(2, _row(), _row(selected=False)),
    _table(10_000, _row(), _row(SWITCH, selected=False)),
    _table(1, _row(NEW_MISS), _row(selected=False)),
    _table(1, _row(("unknown", "unknown", "benign")), _row(selected=False)),
    _table(1, _row(("referred", "referred", "unresolved")), _row(selected=False)),
])
def test_select_exactly_the_available_budget_in_informative_payments(bad):
    with pytest.raises(ValueError):
        payment_followup(bad)


@pytest.mark.parametrize("selected", [False, True])
def test_nonadjacent_repeated_transition_even_with_different_counts_and_amounts(selected):
    data = _table(
        4 if selected else 0,
        _row(selected=selected),
        _row(SWITCH, selected=selected),
        _row(selected=selected, n=2, cents=7),
    )
    with pytest.raises(ValueError):
        payment_followup(data)


@pytest.mark.parametrize("n,cents", [
    (0, 0), (0, 1), (-1, 1), (1, 0), (1, -1), (3, 2), (2, 2 * MAX_CENTS + 1),
    (9_997, 9_997), (10_001, 10_001),
])
def test_amount_limits_apply_per_transition_and_count_limit_across_transitions(n, cents):
    data = _table(
        0,
        _row(SWITCH, selected=False, n=4, cents=50),
        _row(selected=False, n=n, cents=cents),
    )
    with pytest.raises(ValueError):
        payment_followup(data)


class _Integer(int):
    pass


class _Text(str):
    pass


class _Changes(list):
    pass


@pytest.mark.parametrize("bad", [
    None, {}, [_row()], OrderedDict(_table(1, _row())),
    dict(_table(1, _row()), schema="lure-payment-cells-v1"),
    dict(_table(1, _row()), schema=_Text(SCHEMA)),
    dict(_table(1, _row()), before_sha256="0" * 64),
    dict(_table(1), changes=None),
    dict(_table(1), changes=(_row(),)),
    dict(_table(1), changes=_Changes([_row()])),
    _table(0), _table(1, None), _table(1, [_row()]), _table(1, OrderedDict(_row())),
    _table(1, dict(_row(), id="a" * 32)),
])
def test_requires_only_the_public_changes_schema(bad):
    with pytest.raises(ValueError):
        payment_followup(bad)


@pytest.mark.parametrize("budget", [-1, 10_001, False, True, 1.0, 1.5, "1", None, [], _Integer(1)])
def test_budget_must_be_a_plain_bounded_integer(budget):
    with pytest.raises(ValueError):
        payment_followup(_table(budget, _row(selected=budget != 0)))


@pytest.mark.parametrize("bad", [0, 1, 1.0, "true", "false", None, [], {}])
def test_selected_must_be_boolean(bad):
    with pytest.raises(ValueError):
        payment_followup(_table(int(bool(bad)), _row(selected=bad)))


@pytest.mark.parametrize("key", ["payments", "usd_cents"])
@pytest.mark.parametrize("bad", [True, False, 1.0, "1", None, _Integer(1)])
def test_counts_and_cents_must_be_plain_integers(key, bad):
    with pytest.raises(ValueError):
        payment_followup(_table(1, dict(_row(), **{key: bad})))


@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("bad", [
    None, [], WIDE, OrderedDict(_row()["before"]),
    dict(_row()["before"], id="a" * 32),
    dict(_row()["before"], baseline="unresolved"),
    dict(_row()["before"], candidate="unresolved"),
    dict(_row()["before"], label="unknown"),
])
def test_requires_exact_decision_and_label_triples(side, bad):
    with pytest.raises(ValueError):
        payment_followup(_table(1, dict(_row(), **{side: bad})))


@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("key", ["baseline", "candidate", "label"])
@pytest.mark.parametrize("bad", [None, True, [], {}, "", "UNKNOWN", "referred ", "fraud\n"])
def test_invalid_categories_on_either_side(side, key, bad):
    row = _row()
    row[side][key] = bad
    with pytest.raises(ValueError):
        payment_followup(_table(1, row))


@pytest.mark.parametrize("side", ["before", "after"])
@pytest.mark.parametrize("key", ["baseline", "candidate", "label"])
def test_categories_reject_string_subclasses(side, key):
    row = _row()
    row[side][key] = _Text(row[side][key])
    with pytest.raises(ValueError):
        payment_followup(_table(1, row))


@pytest.mark.parametrize("level", ["table", "row", "before", "after"])
def test_every_required_field_must_be_present_and_have_a_plain_string_key(level):
    row = _row()
    data = _table(1, row)
    obj = {"table": data, "row": row, **row}[level]
    for key in tuple(obj):
        value = obj.pop(key)
        with pytest.raises(ValueError):
            payment_followup(data)
        obj[_Text(key)] = value
        with pytest.raises(ValueError):
            payment_followup(data)
        obj[key] = obj.pop(key)


def test_transition_table_can_exceed_the_27_cell_limit():
    decisions = ("unknown", "not_referred", "referred")
    labels = ("unresolved", "benign", "fraud")
    rows = [_row(after=state) for state in product(decisions, decisions, labels)]
    # All 27 outcomes are valid from WIDE; a separate source may also
    # converge on the same completed cell without duplicating a transition.
    report = payment_followup(_table(28, *rows, _row(SWITCH, NEW_MISS)))
    assert report["selected"] == report["total"] == 28
    assert report["completed"] == 9
    assert report["partial"] == 18
    assert report["unchanged"] == 1
