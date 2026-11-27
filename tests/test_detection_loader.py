"""Pruebas de loader."""

from __future__ import annotations

import builtins
import os
from datetime import datetime, timezone

import pytest

from tangie.common import acl
from tangie.detection import loader
from tangie.detection.loader import (
    RejectedRule,
    RuleFileError,
    RuleLoadError,
    build_ruleset,
    load_rules,
    parse_rules_text,
)
from tangie.detection.observation import make_observation
from tangie.detection.regexlint import pattern_digest

_T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def rule_text(rule_id: str = "TG-TST-001", *, extra: str = "", cond: str = "s") -> str:
    return f"""id: {rule_id}
title: Prueba {rule_id}
description: Descripción
category: procesos
severity: media
mitre: {{tactic: TA0002, technique: T1059}}
recommendation: Revisa
source: sysmon
event_ids: [1]
selections:
  s:
    Image|endswith: '\\a.exe'
condition: {cond}
evidence_fields: [Image]
{extra}"""


def _write(directory, name: str, text: str | bytes) -> None:
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    (directory / name).write_bytes(data)


@pytest.fixture
def seguro(monkeypatch):
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)


@pytest.fixture
def espia(monkeypatch, seguro, tmp_path):
    calls: list[str] = []
    real = acl.open_verified_read

    def spy(path, root):
        calls.append(path)
        return real(path, root)

    monkeypatch.setattr(acl, "open_verified_read", spy)
    real_open = builtins.open

    def guarded(file, *a, **kw):
        if isinstance(file, str) and os.path.normcase(file).startswith(os.path.normcase(str(tmp_path))):
            raise AssertionError(f"lectura directa de {file}")
        return real_open(file, *a, **kw)

    monkeypatch.setattr(builtins, "open", guarded)
    return calls


def test_unica_via_de_lectura_es_open_verified_read(tmp_path, espia) -> None:
    _write(tmp_path, "b.yml", rule_text("TG-TST-002"))
    _write(tmp_path, "a.yml", rule_text("TG-TST-001"))
    _write(tmp_path, "nota.txt", "no es una regla")
    (tmp_path / "sub.yml").mkdir()
    result = load_rules(str(tmp_path), str(tmp_path))
    assert [os.path.basename(c) for c in espia] == ["a.yml", "b.yml"]  # ordenado, sin recursión
    assert [r.id for r in result.ruleset.rules] == ["TG-TST-001", "TG-TST-002"]
    assert result.rejected == () and result.files_read == 2 and result.bytes_read > 0


def test_sin_comprobacion_real_se_rechaza_el_archivo(tmp_path) -> None:
    _write(tmp_path, "a.yml", rule_text())
    result = load_rules(str(tmp_path), str(tmp_path))  # los temporales del usuario no son seguros
    assert result.ruleset.rules == ()
    assert result.rejected == (RejectedRule("a.yml", "archivo inseguro o ilegible"),)


def test_directorio_inexistente(tmp_path) -> None:
    with pytest.raises(RuleLoadError):
        load_rules(str(tmp_path / "no"), str(tmp_path))


def test_reglas_invalidas_se_rechazan_y_el_resto_continua(tmp_path, seguro) -> None:
    _write(tmp_path, "a_ok.yml", rule_text("TG-TST-001"))
    _write(tmp_path, "b_extra.yml", rule_text("TG-TST-002", extra="secreto_raro: 1\n"))
    _write(tmp_path, "c_regex.yml", rule_text("TG-TST-003").replace("Image|endswith: '\\a.exe'", "Image|re: '(a+)+$'"))
    _write(tmp_path, "d_cond.yml", rule_text("TG-TST-004", cond="zzz and s"))
    _write(tmp_path, "e_yaml.yml", "id: &a x\nref: *a\n")
    _write(tmp_path, "f_bom.yml", b"\xef\xbb\xbf" + rule_text("TG-TST-005").encode())
    _write(tmp_path, "g_grande.yml", "# " + "x" * 70000 + "\n" + rule_text("TG-TST-006"))
    _write(tmp_path, "h_lista.yml", "rules:\n  - " + rule_text("TG-TST-007").replace("\n", "\n    ") + "\n  - {id: TG-TST-008}\n")
    result = load_rules(str(tmp_path), str(tmp_path))
    assert sorted(r.id for r in result.ruleset.rules) == ["TG-TST-001", "TG-TST-007"]
    files = sorted(r.file for r in result.rejected)
    assert files == ["b_extra.yml", "c_regex.yml", "d_cond.yml", "e_yaml.yml", "f_bom.yml", "g_grande.yml", "h_lista.yml"]
    reasons = {r.file: r.reason for r in result.rejected}
    assert "campo no permitido" in reasons["b_extra.yml"]  # solo el nombre de la clave, nunca valores
    assert "TG-TST-002" in reasons["b_extra.yml"]
    assert "regular" in reasons["c_regex.yml"]
    assert reasons["h_lista.yml"].startswith("TG-TST-008")
    assert all(len(r.reason) <= 300 and "\n" not in r.reason for r in result.rejected)
    assert result.ruleset.rejected == result.rejected


def test_limites_de_archivos_y_tamano_total(tmp_path, seguro, monkeypatch) -> None:
    monkeypatch.setattr(loader, "MAX_FILES", 2)
    for i in range(4):
        _write(tmp_path, f"r{i}.yml", rule_text(f"TG-TST-00{i}"))
    result = load_rules(str(tmp_path), str(tmp_path))
    assert len(result.ruleset.rules) == 2
    assert [r.file for r in result.rejected] == ["r2.yml", "r3.yml"]
    monkeypatch.setattr(loader, "MAX_FILES", 500)
    monkeypatch.setattr(loader, "MAX_TOTAL_BYTES", len(rule_text()) + 10)
    result = load_rules(str(tmp_path), str(tmp_path))
    assert len(result.ruleset.rules) == 1
    assert {r.reason for r in result.rejected} == {"se superó el tamaño total permitido"}


def test_maximo_de_reglas(monkeypatch) -> None:
    monkeypatch.setattr(loader, "MAX_RULES", 2)
    rules = [parse_rules_text(rule_text(f"TG-TST-00{i}").encode(), "x")[0] for i in range(3)]
    rs = build_ruleset(rules)
    assert len(rs.rules) == 2 and len(rs.rejected) == 1


def test_identificadores_duplicados_rechaza_las_posteriores(tmp_path, seguro) -> None:
    _write(tmp_path, "a.yml", rule_text("TG-TST-001"))
    _write(tmp_path, "b.yml", rule_text("TG-TST-001").replace("media", "critica"))
    _write(tmp_path, "c.yml", rule_text("TG-TST-001").replace("media", "baja"))
    result = load_rules(str(tmp_path), str(tmp_path))
    assert len(result.ruleset.rules) == 1 and result.ruleset.rules[0].rule.severity.name == "MEDIUM"
    assert [(r.file, "duplicado" in r.reason) for r in result.rejected] == [("b.yml", True), ("c.yml", True)]


def test_parse_rules_text_lanza_o_acumula() -> None:
    with pytest.raises(RuleFileError):
        parse_rules_text(b"- lista\n", "x")
    with pytest.raises(RuleFileError):
        parse_rules_text(b"id: nada\n", "x")
    with pytest.raises(RuleFileError):
        parse_rules_text(b"rules: []\nextra: 1\n", "x")
    rejected: list[RejectedRule] = []
    assert parse_rules_text(b"- lista\n", "x", rejected) == [] and len(rejected) == 1
    assert parse_rules_text(b"rules: []\n", "x") == []
    assert parse_rules_text(rule_text().encode(), "x")[0].id == "TG-TST-001"


def _after(rule_id: str, ref: str, gb: str = "[User]") -> str:
    return rule_text(rule_id).replace(
        "evidence_fields: [Image]",
        f"correlation: {{type: after, rule: {ref}, group_by: {gb}, window_seconds: 60}}",
    )


def _count(rule_id: str) -> str:
    return rule_text(rule_id).replace(
        "evidence_fields: [Image]",
        "correlation: {type: count, group_by: [User], threshold: 3, window_seconds: 60}",
    )


def test_referencias_after() -> None:
    texts = {
        "TG-TST-001": _count("TG-TST-001"),
        "TG-TST-002": _after("TG-TST-002", "TG-TST-001"),
        "TG-TST-003": _after("TG-TST-003", "TG-TST-099"),  # no existe
        "TG-TST-004": _after("TG-TST-004", "TG-TST-002"),  # apunta a una regla after
        "TG-TST-005": _after("TG-TST-005", "TG-TST-001", "[User, Image]"),  # distinto group_by
    }
    rules = [parse_rules_text(t.encode(), "x")[0] for t in texts.values()]
    rs = build_ruleset(rules)
    assert sorted(rs.by_id) == ["TG-TST-001", "TG-TST-002"]
    assert sorted(r.reason.split(":")[0] for r in rs.rejected) == ["TG-TST-003", "TG-TST-004", "TG-TST-005"]


def test_indice_y_desactivadas() -> None:
    rules = [
        parse_rules_text(rule_text("TG-TST-001").encode(), "x")[0],
        parse_rules_text(rule_text("TG-TST-002").replace("event_ids: [1]", "event_ids: [1, 3]").encode(), "x")[0],
        parse_rules_text(rule_text("TG-TST-003").replace("source: sysmon", "source: sysmon\nenabled: false").encode(), "x")[0],
        parse_rules_text(_count("TG-TST-004").encode(), "x")[0],
        parse_rules_text(_after("TG-TST-005", "TG-TST-004").encode(), "x")[0],
    ]
    rs = build_ruleset(rules, disabled_ids=["TG-TST-001"])
    index = rs.index()
    assert [r.id for r in index[("sysmon", 1)]] == ["TG-TST-002", "TG-TST-004", "TG-TST-005"]
    assert [r.id for r in index[("sysmon", 3)]] == ["TG-TST-002"]
    assert ("security", 1) not in index
    # al desactivar la regla count, la regla after queda inactiva
    assert [r.id for r in rs.index(["TG-TST-004"])[("sysmon", 1)]] == ["TG-TST-002"]


def test_coincidencia_del_compilado() -> None:
    (rule,) = build_ruleset([parse_rules_text(rule_text().encode(), "x")[0]]).rules
    assert rule.matches(make_observation("sysmon", 1, {"Image": "C:\\X\\A.EXE"}, time_utc=_T))
    assert not rule.matches(make_observation("sysmon", 1, {"Image": "C:\\X\\b.exe"}, time_utc=_T))


def test_after_exige_los_mismos_nombres_de_group_by() -> None:
    texts = [
        _count("TG-TST-001"),  # group_by [User]
        _after("TG-TST-002", "TG-TST-001", "[Image]"),  # misma longitud, otro campo
        _after("TG-TST-003", "TG-TST-001", "[User]"),
    ]
    rs = build_ruleset([parse_rules_text(t.encode(), "x")[0] for t in texts])
    assert sorted(rs.by_id) == ["TG-TST-001", "TG-TST-003"]
    assert [r.reason.split(":")[0] for r in rs.rejected] == ["TG-TST-002"]


def test_marcador_systemdrive(monkeypatch) -> None:
    monkeypatch.setattr(loader, "system_drive", lambda: "Z:")
    bs = chr(92)
    text = rule_text().replace(
        "Image|endswith: '" + bs + "a.exe'",
        "Image|startswith: '{systemdrive}" + bs + "windows" + bs + "'\n"
        "    Details|re: '^{systemdrive}" + bs * 2 + "x$'",
    )
    parsed = parse_rules_text(text.encode(), "x")[0]
    approved = [
        pattern_digest(p, c) for p, c in loader.regex_patterns(parsed, substitute=False)
    ]
    assert len(approved) == 1  # la huella es la de la forma del archivo (con el marcador)
    (rule,) = build_ruleset([parsed], regex_manifest=approved).rules

    def mk(image: str, details: str):
        return make_observation("sysmon", 1, {"Image": image, "Details": details}, time_utc=_T)

    ok = mk("Z:" + bs + "Windows" + bs + "a.exe", "Z:" + bs + "x")
    other_drive = mk("C:" + bs + "Windows" + bs + "a.exe", "Z:" + bs + "x")
    other_re = mk("Z:" + bs + "Windows" + bs + "a.exe", "C:" + bs + "x")
    assert rule.matches(ok) and not rule.matches(other_drive) and not rule.matches(other_re)


def test_systemdrive_se_toma_de_winpaths_y_no_del_entorno(monkeypatch) -> None:
    monkeypatch.setenv("SystemDrive", "Q:")
    bs = chr(92)
    monkeypatch.setenv("SystemRoot", "Q:" + bs + "Windows")
    monkeypatch.setattr(loader.winpaths, "windows_dir", lambda: "D:" + bs + "WINDOWS")
    assert loader.system_drive() == "D:"
    monkeypatch.setattr(loader.winpaths, "windows_dir", lambda: bs * 2 + "srv" + bs + "share")
    with pytest.raises(ValueError):
        loader.system_drive()


def test_systemdrive_no_determinable_rechaza_la_regla(monkeypatch) -> None:
    def boom():
        raise ValueError("sin unidad")

    monkeypatch.setattr(loader, "system_drive", boom)
    bs = chr(92)
    text = rule_text().replace(
        "Image|endswith: '" + bs + "a.exe'", "Image|startswith: '{systemdrive}" + bs + "x'"
    )
    rs = build_ruleset([parse_rules_text(text.encode(), "x")[0]])
    assert rs.rules == () and "sin unidad" in rs.rejected[0].reason


def test_proveedores_en_el_esquema() -> None:
    ok = parse_rules_text(rule_text(extra="providers: [A-B, 'C D']\n").encode(), "x")
    assert ok[0].providers == ("A-B", "C D")
    for bad in ("providers: [a, A]\n", "providers: [1]\n", "providers: x\n", "providers: ['']\n"):
        with pytest.raises(RuleFileError):
            parse_rules_text(rule_text(extra=bad).encode(), "x")


def test_always_solo_en_origenes_sinteticos() -> None:
    bs = chr(92)
    synthetic = rule_text().replace("source: sysmon", "source: tamper").replace(
        "Image|endswith: '" + bs + "a.exe'", "Detail|exists: true"
    ).replace("evidence_fields: [Image]", "evidence_fields: [Detail]")
    always = synthetic.replace("condition: s", "condition: always")
    assert parse_rules_text(always.encode(), "x")[0].condition == "always"
    no_sel = always.replace("selections:\n  s:\n    Detail|exists: true\n", "selections: {}\n")
    assert parse_rules_text(no_sel.encode(), "x")[0].selections == {}
    with pytest.raises(RuleFileError):
        parse_rules_text(rule_text(cond="always").encode(), "x")  # origen sysmon
