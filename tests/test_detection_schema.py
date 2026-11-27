"""Pruebas de schema."""

from __future__ import annotations

import copy

import pytest
from pydantic import ValidationError

from tangie.common.models import Category, Severity
from tangie.detection.schema import AfterCorrelation, CountCorrelation, Rule

_BASE = {
    "id": "TG-TST-001",
    "title": "Regla de prueba",
    "description": "Descripción",
    "category": "procesos",
    "severity": "Crítica",
    "mitre": {"tactic": "TA0002", "technique": "T1059.001"},
    "recommendation": "Haz algo",
    "source": "sysmon",
    "event_ids": [1],
    "selections": {"s": {"Image|endswith": ["\\a.exe"], "CommandLine|windash|contains": "-x"}},
    "condition": "s",
    "evidence_fields": ["Image"],
}


def _rule(**changes):
    data = copy.deepcopy(_BASE)
    data.update(changes)
    return Rule.model_validate(data)


def test_regla_valida() -> None:
    r = _rule()
    assert r.severity is Severity.CRITICAL and r.category is Category.PROCESOS
    assert r.event_ids == (1,) and r.enabled and not r.is_tamper


def test_severidad_sin_acentos() -> None:
    assert _rule(severity="critica").severity is Severity.CRITICAL
    assert _rule(severity="ALTA").severity is Severity.HIGH


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": 1},
        {"id": "TG-A-001"},
        {"id": "tg-abc-001"},
        {"id": "TG-ABC-0011"},
        {"title": ""},
        {"title": "x" * 121},
        {"title": "con\x00control"},
        {"description": "x" * 1001},
        {"recommendation": "x" * 1001},
        {"category": "otra"},
        {"category": 3},
        {"severity": "gravisima"},
        {"severity": 3},
        {"mitre": {"tactic": "TA02", "technique": "T1059"}},
        {"mitre": {"tactic": "TA0002", "technique": "T10590"}},
        {"mitre": {"tactic": "TA0002", "technique": "T1059.1"}},
        {"mitre": {"tactic": "TA0002", "technique": "T1059", "x": 1}},
        {"source": "otro"},
        {"event_ids": []},
        {"event_ids": [1, 1]},
        {"event_ids": [70000]},
        {"event_ids": ["1"]},
        {"event_ids": [True]},
        {"event_ids": list(range(33))},
        {"selections": {}},
        {"selections": {"S": {"Image": "x"}}},
        {"selections": {"and": {"Image": "x"}}, "condition": "1 of them"},
        {"selections": {"s": {}}},
        {"selections": {"s": {"CampoInexistente": "x"}}},
        {"selections": {"s": {"Hashes|contains": "x"}, "t": {"ScriptBlockText": "x"}}},
        {"selections": {"s": {"Image|raro": "x"}}},
        {"selections": {"s": {"Image|contains|startswith": "x"}}},
        {"selections": {"s": {"Image|contains|contains": "x"}}},
        {"selections": {"s": {"Image|re|windash": "x"}}},
        {"selections": {"s": {"Image|exists|contains": True}}},
        {"selections": {"s": {"Image|exists": "si"}}},
        {"selections": {"s": {"Image": True}}},
        {"selections": {"s": {"Image": []}}},
        {"selections": {"s": {"Image": [str(i) for i in range(65)]}}},
        {"selections": {"s": {"Image": "x" * 257}}},
        {"selections": {"s": {"Image": 5}}},
        {"selections": {"s": {"Image|contains": ""}}},
        {"selections": {"s": {"Image|re": "(a+)+$"}}},
        {"selections": {"s": {"Image|re": "(a"}}},
        {"selections": {f"s{i}": {"Image": "x"} for i in range(33)}, "condition": "1 of them"},
        {"condition": "zzz"},
        {"condition": "s and"},
        {"condition": "x" * 201},
        {"evidence_fields": ["Nada"]},
        {"evidence_fields": []},
        {"evidence_fields": ["Image", "Image"]},
        {"evidence_fields": [f"F{i}" for i in range(17)]},
        {"enabled": "si"},
        {"is_tamper": 1},
    ],
)
def test_reglas_invalidas(changes) -> None:
    with pytest.raises(ValidationError):
        _rule(**changes)


def test_exists_con_booleano() -> None:
    r = _rule(selections={"s": {"Image|exists": True, "User|exists": False}})
    assert r.selections["s"]["Image|exists"] is True


def test_valores_hasta_el_limite() -> None:
    r = _rule(selections={"s": {"Image|contains": ["x" * 256] * 64}})
    assert len(r.selections["s"]["Image|contains"]) == 64


def test_campos_de_otro_origen() -> None:
    r = _rule(
        source="security", event_ids=[4625],
        selections={"s": {"TargetUserName|exists": True}}, evidence_fields=["TargetUserName"],
    )
    assert r.source == "security"
    with pytest.raises(ValidationError):
        _rule(source="security", event_ids=[4625])  # Image no es campo de Security


def test_correlacion_count() -> None:
    r = _rule(correlation={"type": "count", "group_by": ["User"], "threshold": 5, "window_seconds": 60})
    assert isinstance(r.correlation, CountCorrelation) and r.correlation.group_by == ("User",)
    r2 = _rule(
        correlation={"type": "count", "group_by": ["User"], "threshold": 5, "window_seconds": 60},
        evidence_fields=[],
    )
    assert r2.evidence_fields == ()


@pytest.mark.parametrize(
    "corr",
    [
        {"type": "count", "group_by": [], "threshold": 5, "window_seconds": 60},
        {"type": "count", "group_by": ["User"] * 2, "threshold": 5, "window_seconds": 60},
        {"type": "count", "group_by": ["A", "B", "C", "D", "E"], "threshold": 5, "window_seconds": 60},
        {"type": "count", "group_by": ["Nada"], "threshold": 5, "window_seconds": 60},
        {"type": "count", "group_by": ["User"], "threshold": 1, "window_seconds": 60},
        {"type": "count", "group_by": ["User"], "threshold": 1001, "window_seconds": 60},
        {"type": "count", "group_by": ["User"], "threshold": 5, "window_seconds": 4},
        {"type": "count", "group_by": ["User"], "threshold": 5, "window_seconds": 86401},
        {"type": "count", "group_by": ["User"], "threshold": 5, "window_seconds": 60, "x": 1},
        {"type": "otro", "group_by": ["User"], "window_seconds": 60},
        {"type": "after", "rule": "mala", "group_by": ["User"], "window_seconds": 60},
        {"type": "after", "rule": "TG-TST-001", "group_by": ["User"], "window_seconds": 60},
        {"type": "after", "rule": "TG-TST-002", "group_by": ["User"], "threshold": 3, "window_seconds": 60},
    ],
)
def test_correlaciones_invalidas(corr) -> None:
    with pytest.raises(ValidationError):
        _rule(correlation=corr, evidence_fields=[])


def test_correlacion_after() -> None:
    r = _rule(correlation={"type": "after", "rule": "TG-TST-002", "group_by": ["User"], "window_seconds": 60})
    assert isinstance(r.correlation, AfterCorrelation)


def test_modificador_nodiacritics() -> None:
    r = _rule(selections={"s": {"Image|nodiacritics|endswith": ["\\svchost.exe"], "User|nodiacritics": "x"}})
    assert "Image|nodiacritics|endswith" in r.selections["s"]
    with pytest.raises(ValidationError):
        _rule(selections={"s": {"Image|nodiacritics|cased|endswith": "x"}})
    with pytest.raises(ValidationError):
        _rule(selections={"s": {"Image|nodiacritics|exists": True}})
    with pytest.raises(ValidationError):
        _rule(selections={"s": {"Image|nodiacritic": "x"}})


def test_modelo_inmutable() -> None:
    with pytest.raises(ValidationError):
        _rule().id = "TG-TST-009"  # type: ignore[misc]
