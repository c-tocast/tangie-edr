"""Manifiesto de expresiones regulares aprobadas (regex_manifest.json)."""

from __future__ import annotations

import json
import multiprocessing
import subprocess
import sys
from pathlib import Path

import pytest

from tangie.common import acl
from tangie.detection import loader, regexprobe
from tangie.detection.loader import (
    MANIFEST_NAME,
    RejectedRule,
    build_ruleset,
    load_manifest,
    load_rules,
    parse_manifest,
    parse_rules_text,
    regex_patterns,
)
from tangie.detection.regexlint import pattern_digest
from test_detection_loader import rule_text

_ROOT = Path(__file__).resolve().parent.parent
_RESOURCES = _ROOT / "tangie" / "resources"
_RULES = _RESOURCES / "rules"
_MANIFEST = _RULES / MANIFEST_NAME
_REGENERAR = (
    "Regenera el manifiesto con: .venv\\Scripts\\python.exe tools\\approve_regexes.py "
    "(ejecuta la prueba de tiempo y reescribe regex_manifest.json)."
)


def _shipped_rules():
    rules = []
    for path in sorted(_RULES.glob("*.yml")):
        rejected: list[RejectedRule] = []
        rules.extend(parse_rules_text(path.read_bytes(), path.name, rejected))
        assert rejected == []
    return rules


def _shipped_patterns(*, substitute: bool) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []
    for rule in _shipped_rules():
        out.extend(regex_patterns(rule, substitute=substitute))
    return out


@pytest.fixture
def seguro(monkeypatch):
    monkeypatch.setattr(acl, "_check_sd", lambda sd, label: None)


def test_el_manifiesto_coincide_exactamente_con_los_patrones_incluidos() -> None:
    data = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    expected = sorted({pattern_digest(p, c) for p, c in _shipped_patterns(substitute=False)})
    assert data == expected, f"El manifiesto no coincide con los patrones de las reglas. {_REGENERAR}"


def test_formato_del_manifiesto() -> None:
    data = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    assert data == sorted(data) and len(data) == len(set(data)) and len(data) >= 40
    assert all(len(h) == 64 and h == h.lower() and int(h, 16) >= 0 for h in data)
    assert parse_manifest(_MANIFEST.read_bytes()) == frozenset(data)


def test_todos_los_patrones_incluidos_superan_la_prueba_de_tiempo() -> None:
    items = _shipped_patterns(substitute=True)  # con la unidad real del sistema
    assert len(items) >= 40
    results = regexprobe.probe_many(items)
    failed = {p: m for (p, _), m in results.items() if m is not None}
    assert failed == {}, f"Patrones que no superan la prueba de tiempo: {failed}. {_REGENERAR}"


def test_las_huellas_no_dependen_de_la_maquina(monkeypatch) -> None:
    before = {pattern_digest(p, c) for p, c in _shipped_patterns(substitute=False)}
    monkeypatch.setattr(loader, "system_drive", lambda: "Q:")
    after = {pattern_digest(p, c) for p, c in _shipped_patterns(substitute=False)}
    assert before == after
    assert any("{systemdrive}" in p for p, _ in _shipped_patterns(substitute=False))
    assert not any("{systemdrive}" in p for p, _ in _shipped_patterns(substitute=True))


# --- cargador -------------------------------------------------------------------------


def _re_rule(extra_pattern: str = "abc") -> str:
    return rule_text().replace(
        "Image|endswith: '\\a.exe'", f"Image|re: '{extra_pattern}'"
    )


def test_el_cargador_rechaza_un_patron_no_listado() -> None:
    rule = parse_rules_text(_re_rule("xyz+").encode(), "x")[0]
    rs = build_ruleset([rule], regex_manifest=[pattern_digest("otro")])
    assert rs.rules == ()
    assert "no aprobada" in rs.rejected[0].reason and MANIFEST_NAME in rs.rejected[0].reason
    assert build_ruleset([rule]).rules == ()  # sin manifiesto, ninguna expresión se aprueba


def test_un_patron_listado_se_carga() -> None:
    rule = parse_rules_text(_re_rule("xyz+").encode(), "x")[0]
    rs = build_ruleset([rule], regex_manifest=[pattern_digest("xyz+")])
    assert [r.id for r in rs.rules] == ["TG-TST-001"] and rs.rejected == ()


def test_la_huella_incluye_las_banderas() -> None:
    rule = parse_rules_text(_re_rule("xyz+").replace("Image|re", "Image|cased|re").encode(), "x")[0]
    assert build_ruleset([rule], regex_manifest=[pattern_digest("xyz+", False)]).rules == ()
    assert len(build_ruleset([rule], regex_manifest=[pattern_digest("xyz+", True)]).rules) == 1


def test_patron_aprobado_pero_inseguro_sigue_rechazado_por_el_analisis_estatico() -> None:
    from test_detection_loader import RuleFileError

    with pytest.raises(RuleFileError):  # el esquema aplica el análisis estático antes del manifiesto
        parse_rules_text(_re_rule("(a+)+$").encode(), "x")


def test_las_reglas_incluidas_cargan_sin_procesos_hijo(seguro, monkeypatch) -> None:
    def prohibido(*a, **k):
        raise AssertionError("el cargador no debe usar multiprocessing")

    monkeypatch.setattr(multiprocessing, "get_context", prohibido)
    monkeypatch.setattr(multiprocessing, "Process", prohibido)
    monkeypatch.setattr(multiprocessing, "Pipe", prohibido)
    loader._compile_pattern.cache_clear()  # fuerza la compilación real
    result = load_rules(str(_RULES), str(_RESOURCES))
    assert result.rejected == () and len(result.ruleset.rules) >= 50


def test_ni_el_cargador_ni_el_motor_importan_la_sonda() -> None:
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "import tangie.detection.loader, tangie.detection.engine;"
        "bad = [m for m in ('tangie.detection.regexprobe', 'multiprocessing') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", code, str(_ROOT)],
        capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_manifiesto_ausente_o_invalido_rechaza_las_reglas_con_re(tmp_path, seguro) -> None:
    (tmp_path / "a.yml").write_text(_re_rule("xyz+"), encoding="utf-8")
    result = load_rules(str(tmp_path), str(tmp_path))
    assert result.ruleset.rules == ()
    reasons = {r.file: r.reason for r in result.rejected}
    assert "manifiesto" in reasons[MANIFEST_NAME] and "no aprobada" in reasons["a.yml"]
    (tmp_path / MANIFEST_NAME).write_text('["no-es-una-huella"]', encoding="utf-8")
    result = load_rules(str(tmp_path), str(tmp_path))
    assert result.ruleset.rules == () and MANIFEST_NAME in {r.file for r in result.rejected}


def test_manifiesto_valido_en_el_directorio_se_usa(tmp_path, seguro) -> None:
    (tmp_path / "a.yml").write_text(_re_rule("xyz+"), encoding="utf-8")
    (tmp_path / MANIFEST_NAME).write_text(json.dumps([pattern_digest("xyz+")]), encoding="utf-8")
    result = load_rules(str(tmp_path), str(tmp_path))
    assert [r.id for r in result.ruleset.rules] == ["TG-TST-001"] and result.rejected == ()


def test_el_manifiesto_se_lee_solo_con_open_verified_read(tmp_path, monkeypatch, seguro) -> None:
    (tmp_path / MANIFEST_NAME).write_text("[]", encoding="utf-8")
    seen: list[str] = []
    real = acl.open_verified_read

    def spy(path, root):
        seen.append(Path(path).name)
        return real(path, root)

    monkeypatch.setattr(acl, "open_verified_read", spy)
    assert load_manifest(str(tmp_path), str(tmp_path)) == (frozenset(), None)
    assert seen == [MANIFEST_NAME]


def test_manifiesto_sin_comprobacion_real_es_inseguro(tmp_path) -> None:
    (tmp_path / MANIFEST_NAME).write_text("[]", encoding="utf-8")
    manifest, problem = load_manifest(str(tmp_path), str(tmp_path))
    assert manifest == frozenset() and problem is not None and "inseguro" in problem.reason


@pytest.mark.parametrize(
    "data",
    [b"", b"{}", b'["x"]', b'[1]', b'["' + b"A" * 64 + b'"]', b"\xff", b'["' + b"a" * 64 + b'", 5]'],
)
def test_parse_manifest_rechaza(data: bytes) -> None:
    with pytest.raises(ValueError):
        parse_manifest(data)


def test_parse_manifest_acepta_huellas() -> None:
    h = "a" * 64
    assert parse_manifest(json.dumps([h]).encode()) == frozenset({h})
