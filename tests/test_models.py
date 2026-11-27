"""Pruebas de tangie.common.models."""

import dataclasses
from datetime import datetime, timezone
from types import MappingProxyType

import pytest

from tangie.common.models import Category, Event, Severity, sanitize_text


def test_severity_orden_y_etiquetas() -> None:
    assert (
        Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    )
    assert [s.label_es for s in Severity] == ["Info", "Baja", "Media", "Alta", "Crítica"]


@pytest.mark.parametrize(
    "texto,esperado",
    [
        ("high", Severity.HIGH),
        ("CRITICAL", Severity.CRITICAL),
        ("crítica", Severity.CRITICAL),
        ("critica", Severity.CRITICAL),
        ("CRITICA", Severity.CRITICAL),
        ("Media", Severity.MEDIUM),
        (" baja ", Severity.LOW),
        ("INFO", Severity.INFO),
    ],
)
def test_severity_from_str(texto: str, esperado: Severity) -> None:
    assert Severity.from_str(texto) is esperado


def test_severity_from_str_invalida() -> None:
    with pytest.raises(ValueError):
        Severity.from_str("nada")


def test_category_etiquetas() -> None:
    assert Category("manipulacion").label_es == "Manipulación"
    assert Category.CONFIGURACION.label_es == "Configuración"
    assert len(list(Category)) == 11


def test_sanitize_controles() -> None:
    assert sanitize_text("a\r\nb\tc\x00d\x1b\x85e") == "a  b cd e"
    assert sanitize_text(123) == "123"
    assert sanitize_text("  x  ") == "x"


def test_sanitize_unicode_peligroso() -> None:
    assert sanitize_text("a b c") == "a b c"
    assert sanitize_text("a​b‮c") == "abc"  # Cf: ancho cero / bidi
    assert sanitize_text("ab") == "ab"  # Co
    assert sanitize_text("a\ud800b") == "a�b"  # sustituto aislado


def test_sanitize_str_hostil() -> None:
    class Malo:
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert sanitize_text(Malo()) == "<no imprimible>"


def test_sanitize_entrada_acotada() -> None:
    res = sanitize_text("a" * 10_000_000, max_len=10)
    assert len(res) == 10 and res.endswith("…")


def test_sanitize_truncado() -> None:
    res = sanitize_text("a" * 50, max_len=10)
    assert len(res) == 10 and res.endswith("…")
    assert sanitize_text("a" * 10, max_len=10) == "a" * 10


def _evento(**kw) -> Event:
    base = dict(
        source="sysmon",
        category=Category.PROCESOS,
        severity=Severity.HIGH,
        title="T\n",
        details={"k": "v"},
    )
    base.update(kw)
    return Event(**base)


def test_event_inmutable() -> None:
    ev = _evento()
    with pytest.raises(dataclasses.FrozenInstanceError):
        ev.title = "x"  # type: ignore[misc]
    with pytest.raises(TypeError):
        ev.details["z"] = "1"  # type: ignore[index]


def test_event_copia_y_sanea() -> None:
    d = {"k" * 100: "v" * 5000}
    ev = _evento(details=d, title="t" * 1000, source="s" * 100)
    d["otro"] = "x"
    assert len(ev.details) == 1
    assert len(ev.title) == 256 and len(ev.source) == 64
    assert all(len(k) <= 64 and len(v) <= 4096 for k, v in ev.details.items())


def test_event_colision_de_claves() -> None:
    ev = _evento(details={"a\n": "1", "a\r": "2", "a\t": "3"})
    assert len(ev.details) == 3
    assert set(ev.details) == {"a", "a#2", "a#3"}
    assert set(ev.details.values()) == {"1", "2", "3"}


def test_event_colision_clave_larga() -> None:
    ev = _evento(details={"x" * 70: "1", "x" * 80: "2"})
    assert len(ev.details) == 2
    assert all(len(k) <= 64 for k in ev.details)


def test_event_details_mapping_y_limite() -> None:
    with pytest.raises(ValueError):
        _evento(details=[("a", "b")])
    with pytest.raises(ValueError):
        _evento(details={str(i): "x" for i in range(65)})
    assert len(_evento(details={str(i): "x" for i in range(64)}).details) == 64
    assert isinstance(_evento(details=MappingProxyType({"a": "b"})).details, MappingProxyType)


def test_event_id_valido() -> None:
    assert _evento(event_id="a" * 32).event_id == "a" * 32
    for malo in ("A" * 32, "a" * 31, "g" * 32, "", 5):
        with pytest.raises(ValueError):
            _evento(event_id=malo)


def test_event_severity_tipos() -> None:
    assert _evento(severity=2).severity is Severity.MEDIUM
    for malo in (True, 2.0, "HIGH", 9, None):
        with pytest.raises(ValueError):
            _evento(severity=malo)


def test_event_category_tipos() -> None:
    assert _evento(category="red").category is Category.RED
    for malo in ("inexistente", 3, None):
        with pytest.raises(ValueError):
            _evento(category=malo)


def test_event_rechaza_fecha_ingenua() -> None:
    with pytest.raises(ValueError):
        _evento(timestamp_utc=datetime(2026, 1, 1))


def test_event_defaults_y_to_dict() -> None:
    ev = _evento()
    assert len(ev.event_id) == 32
    assert ev.timestamp_utc.tzinfo is not None
    assert _evento().event_id != ev.event_id
    ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    d = _evento(timestamp_utc=ts).to_dict()
    assert d["timestamp_utc"] == "2026-01-02T03:04:05+00:00"
    assert d["severity"] == 3 and d["category"] == "procesos"
    assert d["details"] == {"k": "v"} and d["title"] == "T"
