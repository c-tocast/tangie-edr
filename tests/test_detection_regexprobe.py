"""Pruebas de regexprobe (herramienta de desarrollo: prueba de tiempo)."""

from __future__ import annotations

import re
import time

import pytest

from tangie.detection import regexprobe
from tangie.detection.regexlint import RegexLintError


def test_prueba_en_proceso_rechaza_con_presupuesto_infimo(monkeypatch) -> None:
    compiled = re.compile(r"abc", re.IGNORECASE)
    regexprobe.check_timing(compiled, frozenset("abc"))  # pasa con el presupuesto real
    monkeypatch.setattr(regexprobe, "MATCH_BUDGET_S", 0.0)
    with pytest.raises(RegexLintError):
        regexprobe.check_timing(compiled, frozenset("abc"))


def test_presupuesto_igual_al_del_motor_y_tamano_maximo() -> None:
    from tangie.detection import engine

    assert regexprobe.MATCH_BUDGET_S * 1e9 <= engine.RULE_BUDGET_NS
    assert regexprobe.ADVERSARIAL_LEN == 65536 and regexprobe.REPETITIONS == 3


def test_se_toma_el_minimo_de_las_repeticiones(monkeypatch) -> None:
    class Spy:
        calls = 0

        def search(self, text: str):
            Spy.calls += 1
            if Spy.calls % 3 == 1:
                time.sleep(0.03)  # una repetición lenta (ruido) no basta para rechazar
            return None

    monkeypatch.setattr(regexprobe, "_SIZES", (128,))
    regexprobe.check_timing(Spy(), frozenset("a"))  # type: ignore[arg-type]
    assert Spy.calls % 3 == 0 and Spy.calls >= 3


@pytest.mark.parametrize(
    "pattern", [r".*\.exe", r".*a.*a.*b", r"[ab]*c"]
)
def test_proceso_hijo_marca_patrones_lentos_sin_colgar(pattern: str) -> None:
    start = time.perf_counter()
    results = regexprobe.probe_many([(pattern, False), (r"abc", False)])
    assert results[(pattern, False)] is not None
    assert results[(r"abc", False)] is None
    assert time.perf_counter() - start < 90


def test_tiempo_limite_duro_termina_el_hijo() -> None:
    items = [("uno", False), ("dos", False)]
    start = time.perf_counter()
    results = regexprobe.probe_many(items, timeout=1.0, startup=0.5, _worker=regexprobe._hang_worker)
    assert time.perf_counter() - start < 60
    assert set(results) == set(items)
    assert all(msg and "límite" in msg for msg in results.values())
