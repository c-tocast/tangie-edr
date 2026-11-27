"""Endurecimiento H1e: línea base, integridad ampliada, sondeo de estado y espera robusta."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import pytest
import win32event

from test_collectors_tamper import (
    FP,
    FP2,
    PATHS,
    FakeWatcher,
    World,
    _config_with_interval,
    _cycle,
    _FakeWin,
    _integrity,
    _open_plain,
    _tree,
    _wait_for,
)
from tangie.collectors import integrity as ig
from tangie.collectors import tamper as tm
from tangie.common.acl import InsecurePathError
from tangie.sysmon.configstate import Baseline

BASE = Baseline(FP, "11" * 32, "2026-11-18T10:00:00+00:00")
BASE2 = Baseline(FP2, "22" * 32, "2026-11-19T10:00:00+00:00")


# --- SEC-05: línea base eliminada o reemplazada ---------------------------------------------


def test_linea_base_eliminada_se_notifica_una_vez_y_se_sigue_comparando() -> None:
    w = World()
    m = w.monitor()
    assert _cycle(w, m) == []
    w.baseline = None
    assert _cycle(w, m) == [8]
    fields = w.sink.obs[-1].fields
    assert fields["Detail"] == "línea base de Sysmon eliminada" and fields["Path"].endswith("sysmon_baseline.json")
    assert fields["Expected"] == FP[:12].lower() and fields["Actual"] == "(ausente)"
    assert _cycle(w, m) == []  # no se repite
    w.fingerprint = FP2  # sigue la deriva frente a la última línea base conocida
    assert _cycle(w, m) == [4]
    assert "baseline" not in m._reasons
    w.baseline = BASE  # reaparece igual: sin nueva notificación
    w.fingerprint = FP
    assert _cycle(w, m) == []
    w.baseline = None
    assert _cycle(w, m) == [8]  # nueva eliminación
    m.stop()


def test_linea_base_reemplazada_se_notifica_siempre() -> None:
    w = World()
    m = w.monitor()
    assert _cycle(w, m) == []
    w.baseline = BASE2
    w.fingerprint = FP2  # coincide con la nueva línea base: no hay deriva
    assert _cycle(w, m) == [8]
    fields = w.sink.obs[-1].fields
    assert fields["Detail"] == "línea base de Sysmon reemplazada"
    assert fields["Expected"] == FP[:12].lower() and fields["Actual"] == FP2[:12].lower()
    assert _cycle(w, m) == []
    w.baseline = BASE
    w.fingerprint = FP
    assert _cycle(w, m) == [8]
    m.stop()


def test_sin_linea_base_desde_el_principio_no_es_eliminacion() -> None:
    w = World()
    w.baseline = None
    m = w.monitor()
    assert _cycle(w, m) == [] and _cycle(w, m) == []
    m.stop()


def test_linea_base_ilegible_conserva_la_comparacion_con_la_ultima_buena() -> None:
    from tangie.sysmon.configstate import BaselineError

    w = World()
    m = w.monitor()
    _cycle(w, m)
    w.baseline = BaselineError("ACL")
    w.fingerprint = FP2
    assert sorted(_cycle(w, m)) == [4, 8]
    m.stop()


# --- SEC-09: sondeo barato del estado cada 5 s ---------------------------------------------------


def test_sondeo_rapido_detecta_parada_sin_esperar_al_ciclo_completo() -> None:
    w = World()
    states: list[tuple[str | None, str | None]] = [("running", "running")]
    m = w.monitor(quick_states=lambda install: states[-1])
    _cycle(w, m)
    assert m._quick_poll(w.mono()) is False and w.sink.obs == []
    states.append(("stopped", "running"))
    assert m._quick_poll(w.mono()) is False
    assert [o.event_id for o in w.sink.obs] == [3]
    assert m._quick_poll(w.mono()) is False and len(w.sink.obs) == 1  # una vez por transición
    w.mono.t += 3600
    m._quick_poll(w.mono())
    assert len(w.sink.obs) == 2  # repetición horaria
    states.append(("running", "running"))
    m._quick_poll(w.mono())
    states.append(("running", "stopped"))
    m._quick_poll(w.mono())
    assert [o.event_id for o in w.sink.obs] == [3, 3, 3]
    m.stop()


def test_sondeo_rapido_pide_ciclo_completo_si_falta_una_parte_y_aisla_errores() -> None:
    w = World()
    m = w.monitor(quick_states=lambda install: (None, "running"))
    _cycle(w, m)
    assert m._quick_poll(w.mono()) is True
    m2 = w.monitor(quick_states=lambda install: ("running", None))
    _cycle(w, m2)
    assert m2._quick_poll(w.mono()) is True

    def boom(install: Any) -> Any:
        raise RuntimeError("scm")

    m3 = w.monitor(quick_states=boom)
    _cycle(w, m3)
    assert m3._guard_poll() is False
    assert m3.check_errors == 1 and "sondeo rápido" in m3._reasons["check_poll"]
    for monitor in (m, m2, m3):
        monitor.stop()


def test_sondeo_rapido_sin_sysmon_no_hace_nada() -> None:
    w = World()
    w.install, w.driver = None, None
    m = w.monitor(quick_states=lambda install: ("running", "running"))
    _cycle(w, m)
    assert m._quick_poll(w.mono()) is False
    m.stop()


def test_hilo_detecta_la_parada_por_sondeo_con_intervalo_largo() -> None:
    w = World()
    state = {"value": ("running", "running")}
    m =tm.TamperMonitor(
        _config_with_interval(3600), w.sink, paths=PATHS,
        clock=w.clock, monotonic=time.monotonic, locate=w._locate, driver_state=lambda: w.driver,
        verify=w._verify, fingerprint=lambda: w.fingerprint, baseline=lambda: w.baseline,
        publisher=lambda p: None, frozen=False, watcher=FakeWatcher(),
        stat=w.stat_fn, min_gap_seconds=0.0, state_poll_seconds=0.5,
        quick_states=lambda install: state["value"],
    )  # fmt: skip
    m.start()
    try:
        assert _wait_for(lambda: m.cycles >= 1)
        state["value"] = ("stopped", "running")
        assert _wait_for(lambda: w.sink.ids() == [3], timeout=8)
        assert m.cycles == 1  # sin ciclo completo: lo vio el sondeo
    finally:
        m.stop(timeout=5.0)


# --- SEC-11: espera robusta ---------------------------------------------------------------------


class _RaisingWin(_FakeWin):
    def WaitForMultipleObjects(self, handles: list[Any], wait_all: bool, ms: int) -> int:
        self.calls.append((list(handles), wait_all, ms))
        raise RuntimeError("fallo de espera")


def test_si_la_espera_falla_se_sondea_por_intervalo_y_no_muere_el_hilo() -> None:
    w = World()
    fake = _RaisingWin(win32event.WAIT_TIMEOUT)
    m = w.monitor(win=fake, state_poll_seconds=0.5)
    m.start()
    try:
        assert _wait_for(lambda: m.cycles >= 3, timeout=8)
        assert "la espera de notificaciones falló" in m._reasons["wait"]
        assert m._thread is not None and m._thread.is_alive()
    finally:
        m.stop(timeout=5.0)
    assert m._thread is not None and not m._thread.is_alive()


# --- SEC-08: integridad ampliada --------------------------------------------------------------------------


def test_se_detectan_archivos_anadidos_de_cualquier_tipo_incluidas_subcarpetas(tmp_path: Path) -> None:
    integ, install, resources = _integrity(tmp_path)
    (install / "_internal").mkdir()
    (install / "_internal" / "lib.dll").write_bytes(b"MZ-lib")
    assert integ.start() == []
    (install / "_internal" / "payload.txt").write_text("x", "utf-8")  # no ejecutable, subcarpeta
    (install / "_internal" / "otra.pyd").write_bytes(b"MZ-evil")  # ejecutable en subcarpeta
    (install / "_internal" / "sub").mkdir()
    (install / "_internal" / "sub" / "deep.cfg").write_text("y", "utf-8")
    changes = integ.check()
    got = {(c.key, c.kind) for c in changes}
    assert got == {
        ("_internal/payload.txt", "added"), ("_internal/otra.pyd", "added"), ("_internal/sub/deep.cfg", "added"),
    }  # fmt: skip
    pyd = next(c for c in changes if c.key.endswith("otra.pyd"))
    assert pyd.actual == hashlib.sha256(b"MZ-evil").hexdigest().upper()
    (install / "_internal" / "lib.dll").write_bytes(b"MZ-lib-troyano")
    assert ("_internal/lib.dll", "modified") in {(c.key, c.kind) for c in integ.check()}


def test_legible_a_ilegible_cuenta_como_modificado(tmp_path: Path) -> None:
    install, resources = _tree(tmp_path)
    locked: set[str] = set()

    def opener(path: str, root: str) -> Any:
        if Path(path).name in locked:
            raise PermissionError("bloqueo exclusivo")
        return open(path, "rb")

    integ = ig.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=opener)
    assert integ.start() == []
    locked.add("Tangie.exe")
    (change,) = integ.check()
    assert (change.key, change.kind, change.actual) == ("tangie.exe", "modified", ig.SENT_UNREADABLE)
    assert integ.unreadable == 1


def test_se_hashean_las_rutas_del_manifiesto_aunque_no_sean_ejecutables(tmp_path: Path) -> None:
    integ, install, _ = _integrity(tmp_path)
    (install / "extra.dat").write_bytes(b"datos")
    good = hashlib.sha256(b"datos").hexdigest()
    (install / "install_manifest.json").write_text(
        json.dumps({"version": 1, "files": {"EXTRA.dat": good, "falta/otro.bin": "11" * 32}}), "utf-8"
    )
    changes = integ.start()
    assert [(c.key, c.kind) for c in changes] == [("falta/otro.bin", "removed")]  # EXTRA.dat coincide (sin mayúsculas)
    (install / "extra.dat").write_bytes(b"cambiado")
    assert ("extra.dat", "modified") in {(c.key, c.kind) for c in integ.check()}


@pytest.mark.parametrize(
    "document",
    [
        '{"version": 2, "files": {}}',
        '{"version": 1}',
        '{"version": 1, "files": [], "x": 1}',
        '{"version": 1, "files": {"a": "zz"}}',
        '{"version": 1, "files": {"a": "' + "1" * 63 + '"}}',
        '{"version": 1, "files": {"a": "' + "1" * 64 + '", "a": "' + "2" * 64 + '"}}',  # clave duplicada
        '{"version": 1, "files": {"A": "' + "1" * 64 + '", "a": "' + "2" * 64 + '"}}',  # duplicada sin mayúsculas
        '{"version": 1, "files": {"../x": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"a/../x": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"C:/x": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"/x": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"a\\\\b": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"": "' + "1" * 64 + '"}}',
        '{"version": 1, "files": {"a//b": "' + "1" * 64 + '"}}',
        "[]",
        "no json",
    ],
)
def test_manifiesto_entregado_invalido(document: str) -> None:
    with pytest.raises(ValueError):
        ig.parse_install_manifest(document.encode("utf-8"))


def test_manifiesto_valido_y_tope() -> None:
    ok = ig.parse_install_manifest(
        json.dumps({"version": 1, "files": {"_internal/a.dll": "ab" * 32, "Tangie.exe": "CD" * 32}}).encode()
    )
    assert ok["_internal/a.dll"] == ("_internal/a.dll", "AB" * 32) and ok["tangie.exe"][0] == "Tangie.exe"
    with pytest.raises(ValueError):
        ig.parse_install_manifest(json.dumps({"version": 1, "files": {"a": "11" * 32, "b": "11" * 32}}).encode(), 1)


def test_collect_se_interrumpe_entre_archivos(tmp_path: Path) -> None:
    integ, _, _ = _integrity(tmp_path)
    calls = {"n": 0}

    def should_stop() -> bool:
        calls["n"] += 1
        return calls["n"] > 3

    with pytest.raises(ig.IntegrityAborted):
        integ.collect(should_stop)
    assert integ.collect(None).hashes  # sin parada, se completa


def test_el_monitor_no_emite_si_se_interrumpe_la_comprobacion(tmp_path: Path) -> None:
    integ, _, resources = _integrity(tmp_path)
    w = World()
    m = w.monitor(integrity=integ)
    m._stopping = lambda: True  # type: ignore[method-assign]
    assert _cycle(w, m) == []
    m.stop()


def test_recursos_fuera_de_la_instalacion_usan_el_prefijo_resources(tmp_path: Path) -> None:
    install = tmp_path / "inst"
    install.mkdir()
    (install / "a.exe").write_bytes(b"MZ")
    res = tmp_path / "res"
    (res / "rules").mkdir(parents=True)
    (res / "rules" / "r.yml").write_text("r", "utf-8")
    integ = ig.InstallIntegrity(str(install), str(res), str(tmp_path), opener=_open_plain)
    assert integ.start() == []
    (res / "rules" / "r.yml").write_text("cambiado", "utf-8")
    assert [(c.key, c.kind) for c in integ.check()] == [("resources/rules/r.yml", "modified")]


def test_no_se_siguen_uniones_ni_enlaces_de_directorio(tmp_path: Path) -> None:
    import subprocess

    install, resources = _tree(tmp_path)
    outside = tmp_path / "fuera"
    outside.mkdir()
    (outside / "x.dll").write_bytes(b"MZ")
    integ = ig.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=_open_plain)
    assert integ.start() == []
    junction = install / "unionmala"
    proc = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True, timeout=20, shell=False, check=False,
    )  # fmt: skip
    if proc.returncode != 0:
        pytest.skip("no se pudo crear la unión de directorio")
    changes = integ.check()
    assert [(c.key, c.kind) for c in changes] == [("unionmala", "added")]  # la unión se lista, no se recorre


def test_apertura_insegura_sigue_notificandose(tmp_path: Path) -> None:
    install, resources = _tree(tmp_path)

    def opener(path: str, root: str) -> Any:
        if path.endswith("a.yml"):
            raise InsecurePathError("x")
        return open(path, "rb")

    integ = ig.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=opener)
    assert [(c.key, c.kind) for c in integ.start()] == [("resources/rules/a.yml", "insecure")]
