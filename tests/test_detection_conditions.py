"""Pruebas de conditions."""

from __future__ import annotations

import random

import pytest

from tangie.detection.conditions import (
    ConditionError,
    evaluate,
    parse_condition,
    referenced_names,
)

_NAMES = ("a", "b", "c", "sel_x", "sel_y", "other")


def _ev(text: str, true: set[str]) -> bool:
    return evaluate(parse_condition(text, _NAMES), lambda n: n in true)


def test_precedencia() -> None:
    assert _ev("a or b and c", {"a"}) is True  # and antes que or
    assert _ev("a or b and c", {"b"}) is False
    assert _ev("not a and b", {"b"}) is True  # not antes que and
    assert _ev("not a and b", {"a", "b"}) is False
    assert _ev("not a or b", set()) is True
    assert _ev("not not a", {"a"}) is True


def test_parentesis() -> None:
    assert _ev("(a or b) and c", {"a"}) is False
    assert _ev("(a or b) and c", {"a", "c"}) is True
    assert _ev("not (a or b)", set()) is True
    assert _ev("((a))", {"a"}) is True


def test_cuantificadores() -> None:
    assert _ev("1 of sel_*", {"sel_y"}) is True
    assert _ev("1 of sel_*", {"other"}) is False
    assert _ev("all of sel_*", {"sel_x"}) is False
    assert _ev("all of sel_*", {"sel_x", "sel_y"}) is True
    assert _ev("1 of them", {"other"}) is True
    assert _ev("all of them", {"a", "b", "c", "sel_x", "sel_y"}) is False
    assert _ev("all of them", set(_NAMES)) is True
    assert _ev("a and not 1 of sel_*", {"a"}) is True


def test_cortocircuito() -> None:
    seen: list[str] = []

    def lookup(name: str) -> bool:
        seen.append(name)
        return name == "a"

    evaluate(parse_condition("a or b or c", _NAMES), lookup)
    assert seen == ["a"]
    seen.clear()
    evaluate(parse_condition("b and a and c", _NAMES), lookup)
    assert seen == ["b"]


def test_referencias() -> None:
    assert referenced_names(parse_condition("a and not (b or 1 of sel_*)", _NAMES)) == {
        "a", "b", "sel_x", "sel_y",
    }


@pytest.mark.parametrize(
    "text",
    [
        "", "   ", "zzz", "a b", "a and", "and a", "a or or b", "(a", "a)", "()", "not",
        "1 of", "1 of nada_*", "1 of sel_", "2 of them", "all them", "a & b", "a; b",
        "__import__('os')", "a.b", "1 of *", "of them", "them", "a*", "1 of a b",
        "1of them", "a" * 201, "A", "a and A",
    ],
)
def test_errores(text: str) -> None:
    with pytest.raises(ConditionError):
        parse_condition(text, _NAMES)


def test_limites_de_profundidad_y_tokens() -> None:
    parse_condition("(" * 8 + "a" + ")" * 8, _NAMES)
    with pytest.raises(ConditionError):
        parse_condition("(" * 9 + "a" + ")" * 9, _NAMES)
    parse_condition("not " * 8 + "a", _NAMES)
    with pytest.raises(ConditionError):
        parse_condition("not " * 9 + "a", _NAMES)
    with pytest.raises(ConditionError):
        parse_condition(" or ".join(["a"] * 100), _NAMES)  # >200 caracteres
    with pytest.raises(ConditionError):
        parse_condition("(" * 100 + "a" + ")" * 100, _NAMES)


def test_always_solo_si_se_permite() -> None:
    with pytest.raises(ConditionError):
        parse_condition("always", _NAMES)
    node = parse_condition("always", _NAMES, allow_always=True)
    assert evaluate(node, lambda n: False) is True
    assert referenced_names(node) == frozenset()
    assert evaluate(parse_condition("not always or a", _NAMES, allow_always=True), lambda n: n == "a")
    assert not evaluate(parse_condition("not always", _NAMES, allow_always=True), lambda n: True)


def test_fuzz_solo_lanza_condition_error() -> None:
    rng = random.Random(1234)
    vocab = ["a", "b", "sel_x", "sel_*", "and", "or", "not", "(", ")", "1", "all", "of",
             "them", "*", "x", " ", "‐", "'", "é", "0"]
    for _ in range(3000):
        text = " ".join(rng.choice(vocab) for _ in range(rng.randint(0, 25)))
        try:
            node = parse_condition(text, _NAMES)
        except ConditionError:
            continue
        evaluate(node, lambda n: rng.random() < 0.5)
    for _ in range(1000):
        text = "".join(chr(rng.randint(0, 0x2FF)) for _ in range(rng.randint(0, 60)))
        try:
            parse_condition(text, _NAMES)
        except ConditionError:
            pass
