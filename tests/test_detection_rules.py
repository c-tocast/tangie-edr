"""Reglas incluidas: carga limpia y casos positivos/negativos por regla."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from tangie.common import acl
from tangie.common.models import Category, Severity
from tangie.detection.fields import known_fields
from tangie.detection.loader import load_rules
from tangie.detection.observation import make_observation
from tangie.detection.schema import AfterCorrelation, CountCorrelation
from tangie.detection.yamlsafe import load_strict

_ROOT = Path(__file__).resolve().parent.parent
_RESOURCES = _ROOT / "tangie" / "resources"
_RULES = _RESOURCES / "rules"
_CASES = Path(__file__).resolve().parent / "fixtures" / "rule_cases"
_T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(scope="module")
def shipped():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(acl, "_check_sd", lambda sd, label: None)
        return load_rules(str(_RULES), str(_RESOURCES))


def _load_cases() -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    for path in sorted(_CASES.glob("*.yml")):
        data = load_strict(path.read_bytes())
        for rule_id, cases in data.items():
            for case in cases:
                out.append((rule_id, case))
    return out


_ALL_CASES = _load_cases()


def test_reglas_incluidas_sin_rechazos(shipped) -> None:
    assert shipped.rejected == ()
    assert shipped.ruleset.rejected == ()
    assert len(shipped.ruleset.rules) >= 30
    assert shipped.files_read == len(list(_RULES.glob("*.yml")))


def test_ids_unicos_y_metadatos(shipped) -> None:
    ids = [r.id for r in shipped.ruleset.rules]
    assert len(ids) == len(set(ids))
    for r in shipped.ruleset.rules:
        spec = r.rule
        assert spec.recommendation and spec.mitre.tactic and spec.mitre.technique
        assert isinstance(spec.severity, Severity) and isinstance(spec.category, Category)
        assert spec.title and spec.description


def test_campos_referenciados_son_conocidos(shipped) -> None:
    for r in shipped.ruleset.rules:
        fields = known_fields(r.rule.source)
        for matchers in r.selections.values():
            for m in matchers:
                assert m.field in fields, (r.id, m.field)
        assert set(r.rule.evidence_fields) <= fields
        if r.rule.correlation is not None:
            assert set(r.rule.correlation.group_by) <= fields


def test_referencias_after_resuelven(shipped) -> None:
    by_id = shipped.ruleset.by_id
    found = 0
    for r in shipped.ruleset.rules:
        corr = r.rule.correlation
        if isinstance(corr, AfterCorrelation):
            found += 1
            target = by_id[corr.rule].rule.correlation
            assert isinstance(target, CountCorrelation)
            assert len(target.group_by) == len(corr.group_by)
    assert found >= 1


def test_reglas_tamper_son_de_manipulacion(shipped) -> None:
    tamper = [r.rule for r in shipped.ruleset.rules if r.rule.is_tamper]
    assert len(tamper) >= 5
    assert all(r.category is Category.MANIPULACION for r in tamper)


def test_toda_regla_tiene_caso_positivo_y_negativo(shipped) -> None:
    seen: dict[str, set[bool]] = {}
    for rule_id, case in _ALL_CASES:
        seen.setdefault(rule_id, set()).add(case["expect"])
    for r in shipped.ruleset.rules:
        if r.rule.condition == "always":  # siempre verdadera: no admite caso negativo
            assert seen.get(r.id) == {True}, r.id
        else:
            assert seen.get(r.id) == {True, False}, r.id
    assert set(seen) <= {r.id for r in shipped.ruleset.rules}


@pytest.mark.parametrize(
    ("rule_id", "case"),
    _ALL_CASES,
    ids=[f"{rid}:{c['name']}" for rid, c in _ALL_CASES],
)
def test_casos_de_reglas(shipped, rule_id: str, case: dict) -> None:
    rule = shipped.ruleset.by_id[rule_id]
    event_id = case.get("event_id", rule.rule.event_ids[0])
    assert event_id in rule.rule.event_ids
    provider = case.get("provider", rule.rule.providers[0] if rule.rule.providers else "")
    obs = make_observation(
        rule.rule.source, event_id, case["fields"], time_utc=_T0, provider=provider, record_id=1
    )
    assert rule.matches(obs) is case["expect"]


def test_proveedor_falsificado_no_activa_la_regla(shipped) -> None:
    checked = 0
    for rule_id, case in _ALL_CASES:
        rule = shipped.ruleset.by_id[rule_id]
        if not rule.rule.providers or not case["expect"]:
            continue
        event_id = case.get("event_id", rule.rule.event_ids[0])
        good = make_observation(
            rule.rule.source, event_id, case["fields"], time_utc=_T0,
            provider=rule.rule.providers[0].upper(), record_id=1,
        )
        spoof = make_observation(
            rule.rule.source, event_id, case["fields"], time_utc=_T0,
            provider="Proveedor-Falso", record_id=1,
        )
        assert rule.matches(good)  # sin distinguir mayúsculas
        assert not rule.matches(spoof)
        checked += 1
    assert checked >= 40


def test_rutas_dependientes_de_la_unidad_del_sistema(shipped) -> None:
    from tangie.detection import loader

    drive = loader.system_drive()
    assert len(drive) == 2 and drive.endswith(":")


def test_proveedores_esperados(shipped) -> None:
    expected = {
        "sysmon": {"Microsoft-Windows-Sysmon"},
        "defender": {"Microsoft-Windows-Windows Defender"},
        "powershell": {"Microsoft-Windows-PowerShell"},
    }
    for r in shipped.ruleset.rules:
        spec = r.rule
        if spec.source in expected:
            assert set(spec.providers) == expected[spec.source], spec.id
        elif spec.source == "security":
            assert set(spec.providers) in (
                {"Microsoft-Windows-Security-Auditing"}, {"Microsoft-Windows-Eventlog"}
            ), spec.id
        elif spec.source == "system":
            assert set(spec.providers) in (
                {"Service Control Manager"}, {"Microsoft-Windows-Eventlog"}
            ), spec.id
        else:
            assert spec.providers == (), spec.id


def test_mitre_ids_vigentes(shipped) -> None:
    from tangie.detection import engine

    assert engine.ATTACK_VERSION == "20.1"
    pairs = {r.id: (r.rule.mitre.tactic, r.rule.mitre.technique) for r in shipped.ruleset.rules}
    pairs.update({"builtin": (engine.BUILTIN_TACTIC, engine.BUILTIN_TECHNIQUE)})
    for name, (tactic, technique) in pairs.items():
        assert not technique.startswith("T1562"), name
        assert technique != "T1070.001", name
        assert not (tactic == "TA0005" and technique.startswith("T1685")), name
    expected = {
        "TG-PRC-010": ("TA0112", "T1685"), "TG-TMP-002": ("TA0112", "T1685"),
        "TG-TMP-004": ("TA0112", "T1685"), "TG-TMP-005": ("TA0112", "T1685"),
        "TG-TMP-006": ("TA0112", "T1685"), "TG-TMP-007": ("TA0112", "T1685"),
        "TG-MAL-003": ("TA0112", "T1685"), "TG-MAL-004": ("TA0112", "T1685"),
        "TG-MAL-005": ("TA0112", "T1685"), "TG-TMP-003": ("TA0112", "T1685.001"),
        "TG-TMP-001": ("TA0112", "T1685.005"), "TG-TMP-008": ("TA0112", "T1685.005"),
        "TG-PRC-004": ("TA0005", "T1218"), "TG-PRC-007": ("TA0005", "T1036.005"),
        "TG-INJ-001": ("TA0005", "T1055"), "builtin": ("TA0112", "T1685"),
    }
    for name, ids in expected.items():
        assert pairs[name] == ids, name


def test_reglas_tamper_sinteticas_usan_always(shipped) -> None:
    for rule_id in ("TG-TMP-004", "TG-TMP-005", "TG-TMP-006", "TG-TMP-007"):
        assert shipped.ruleset.by_id[rule_id].rule.condition == "always"
