"""Pruebas de yamlsafe."""

from __future__ import annotations

import pytest

from tangie.detection.yamlsafe import MAX_YAML_BYTES, StrictYamlError, load_strict


def test_documento_valido() -> None:
    assert load_strict(b"a: 1\nb: [x, 'y']\nc: {d: true}\n") == {"a": 1, "b": ["x", "y"], "c": {"d": True}}


def test_documento_vacio() -> None:
    assert load_strict(b"") is None


@pytest.mark.parametrize(
    "text",
    [
        b"a: &x 1\nb: *x\n",
        b"a: &x [1]\n",
        b"a: 1\na: 2\n",
        b"1: a\n",
        b"true: a\n",
        b"? [a]\n: b\n",
        b"a: 1\n---\nb: 2\n",
        b"a: !!python/object/apply:os.system ['x']\n",
        b"a: !!binary aGk=\n",
        b"a: !custom x\n",
        b"base: &b {x: 1}\nm:\n  <<: *b\n",
        b"<<: {a: 1}\n",
        b"\xef\xbb\xbfa: 1\n",
        b"a: \xff\xfe\n",
        b"a: \x00\n",
        b"a: [" + b"[" * 40 + b"]" * 40 + b"]\n",
        b"a: " + b"x" * MAX_YAML_BYTES,
        b"a: [unterminated\n",
    ],
)
def test_rechazados(text: bytes) -> None:
    with pytest.raises(StrictYamlError):
        load_strict(text)


def test_anidamiento_profundo_extremo_no_desborda_la_pila() -> None:
    with pytest.raises(StrictYamlError):
        load_strict(b"[" * 30000 + b"]" * 30000)


def test_anidamiento_en_el_limite() -> None:
    ok = b"a: " + b"[" * 15 + b"]" * 15
    assert load_strict(ok)
    with pytest.raises(StrictYamlError):
        load_strict(b"a: " + b"[" * 17 + b"]" * 17)


def test_tipo_no_bytes() -> None:
    with pytest.raises(StrictYamlError):
        load_strict("a: 1")  # type: ignore[arg-type]


def test_mensajes_no_reproducen_contenido() -> None:
    with pytest.raises(StrictYamlError) as info:
        load_strict(b"secreto: [\n")
    assert "secreto" not in str(info.value)
