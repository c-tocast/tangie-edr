"""Pruebas de regexlint (análisis estático y huellas del manifiesto)."""

from __future__ import annotations

import re

import pytest

from tangie.detection import regexlint
from tangie.detection.regexlint import RegexLintError, compile_safe, lint_pattern, pattern_digest


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a+)+$",
        r"(a|aa)+$",
        r"(.*a){20}",
        r"(a*)*b",
        r"(?:a+){2,}",
        r"(a)\1",
        r"(?P<x>a)(?P=x)",
        r"a(?=b)",
        r"a(?!b)",
        r"(?<=a)b",
        r"(?<!a)b",
        r"(?>a+)",
        r"a++b",
        r"(a)?(?(1)b|c)",
        r"(foo|bar)+",
        r"a{1,1000}{2}",
        r"(?:x{1,5000}){3}",
        r".*a.*b.*c.*d",
        "a" * 513,
        "",
        "(",
        "[a-",
    ],
)
def test_patrones_rechazados(pattern: str) -> None:
    with pytest.raises(RegexLintError):
        compile_safe(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        r"^[a-z]:\\windows\\(system32|syswow64)\\",
        r"\s[-/](enc|ec)\s+[a-z0-9+/=]{12,}",
        r"(\.[0-9]{1,3}){3}$",
        r"(foo|bar)baz",
        r"(?:a|b){1,5}",
        r"^[^\\]+\.exe$",
        r"\.exe$",
        r"[^\x00-\x7fÀ-ɏ][^\\]*$",
        r"(^|[\s;|(&\"'{}\\])iex($|[\s(\"';|){}])",
    ],
)
def test_patrones_benignos(pattern: str) -> None:
    compiled = compile_safe(pattern)
    assert compiled.flags & re.IGNORECASE


def test_cased_no_ignora_mayusculas() -> None:
    assert compile_safe("abc", cased=False).search("ABC")
    assert compile_safe("abc", cased=True).search("ABC") is None


@pytest.mark.parametrize(
    "pattern",
    [
        r"(a|ab){1,200}",
        r"(?:ab|cd){2,}",
        r"(foo|bar){2}",
        r"(?:\w\w?)+",
        r"(?:a{1,255}){1,255}",
        r"(?:a?b){2,5}",
        r"(?:[ab]c?){3}",
    ],
)
def test_repeticiones_peligrosas_rechazadas(pattern: str) -> None:
    with pytest.raises(RegexLintError):
        lint_pattern(pattern)


@pytest.mark.parametrize(
    "pattern",
    [
        r"(\.[0-9]{1,3}){3}",  # cuerpo de anchura variable, pero empieza por un literal
        r"(?:ab){2,5}",
        r"[a-z]{1,255}",
        r"(?:\w){2,}",
        r"(foo|bar)baz",
        r"(a|ab)c",
    ],
)
def test_repeticiones_admitidas(pattern: str) -> None:
    lint_pattern(pattern)


def test_lint_devuelve_literales() -> None:
    assert {"a", "b", "c"} <= lint_pattern("a[bc]")


def test_mensajes_no_reproducen_el_patron() -> None:
    with pytest.raises(RegexLintError) as info:
        compile_safe("(secreto+)+")
    assert "secreto" not in str(info.value)


def test_huella_del_patron() -> None:
    d = pattern_digest("abc")
    assert d == pattern_digest("abc", False) and len(d) == 64 and d == d.lower()
    assert d != pattern_digest("abc", True)  # las banderas forman parte de la huella
    assert d != pattern_digest("abd")
    assert pattern_digest("{systemdrive}x") != pattern_digest("C:x")  # forma del archivo de reglas


def test_el_modulo_estatico_no_importa_procesos_ni_relojes() -> None:
    names = vars(regexlint)
    assert "multiprocessing" not in names and "time" not in names
    assert not hasattr(regexlint, "probe_many") and not hasattr(regexlint, "check_timing")
