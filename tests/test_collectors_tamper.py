"""Monitor de manipulación (tangie.collectors.tamper) con dobles: transiciones, ritmo y aislamiento."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import pywintypes
import win32event

from collectors_support import Clock, Mono
from tangie.collectors import integrity as tm_integrity
from tangie.collectors import tamper as tm
from tangie.collectors.base import Collector
from tangie.common.acl import InsecurePathError
from tangie.common.config import TangieConfig
from tangie.common.paths import TangiePaths
from tangie.detection.fields import TAMPER_FIELDS
from tangie.sysmon.configstate import Baseline, BaselineError, ConfigStateError
from tangie.sysmon.locate import InvalidImagePathError, LocateError, SysmonInstall
from tangie.sysmon.registry import RegistryError
from tangie.sysmon.verify import SysmonVerdict

SYSMON = "C:\\WINDOWS\\Sysmon64.exe"
FP = "AA" * 32
FP2 = "BB" * 32
FP3 = "CC" * 32
RUNNING = SysmonInstall("Sysmon64", SYSMON, True, "running", "running")
PATHS = TangiePaths(
    install_dir="C:\\x", resources_dir="C:\\x\\r", data_root="C:\\d", data_dir="C:\\d\\data",
    logs_dir="C:\\d\\logs", config_path="C:\\d\\c.json", db_path="C:\\d\\data\\t.db",
)  # fmt: skip


def _trusted(**kw: Any) -> SysmonVerdict:
    return SysmonVerdict(True, (), kw.get("warnings", ()), SYSMON, sha256="AB" * 32, version=(15, 22, 0, 0))


def _untrusted(*reasons: str) -> SysmonVerdict:
    return SysmonVerdict(False, tuple(reasons), (), SYSMON, sha256="CD" * 32, version=(15, 22, 0, 0))


class Sink:
    def __init__(self) -> None:
        self.obs: list[Any] = []
        self.accept = True
        self.error: Exception | None = None
        self.refused = 0

    def submit_observation(self, obs: Any) -> bool:
        if self.error is not None:
            raise self.error
        if not self.accept:
            self.refused += 1
            return False
        self.obs.append(obs)
        return True

    def submit_bookmark(self, channel: str, xml: str) -> bool:
        return True

    def ids(self) -> list[int]:
        return [o.event_id for o in self.obs]


class FakeWatcher:
    def __init__(self, events: list[Any] | None = None, failed: bool = False) -> None:
        self.events = events or []
        self.failed = failed
        self.consumed: list[int] = []
        self.refreshes = 0
        self.closed = False

    def refresh(self) -> None:
        self.refreshes += 1

    def handles(self) -> list[Any]:
        return list(self.events)

    def consume(self, position: int) -> None:
        self.consumed.append(position)

    def close(self) -> None:
        self.closed = True


class World:
    """Estado mutable que leen los dobles inyectados en el monitor."""

    def __init__(self) -> None:
        self.install: Any = RUNNING
        self.driver: str | None = "running"
        self.verdict: SysmonVerdict = _trusted()
        self.verify_calls = 0
        self.fingerprint: Any = FP
        self.baseline: Any = Baseline(FP, "11" * 32, "2026-11-18T10:00:00+00:00")
        self.publisher: Any = None
        self.stat = (1000, 5)
        self.mono = Mono(1000.0)
        self.clock = Clock()
        self.sink = Sink()
        self.heartbeats: list[datetime] = []

    def _locate(self) -> Any:
        if isinstance(self.install, Exception):
            raise self.install
        return self.install

    def _verify(self, install: SysmonInstall) -> SysmonVerdict:
        self.verify_calls += 1
        if isinstance(self.verdict, Exception):
            raise self.verdict
        return self.verdict

    def _value(self, name: str) -> Any:
        value = getattr(self, name)
        if isinstance(value, Exception):
            raise value
        return value

    def stat_fn(self, path: str) -> Any:
        return type("St", (), {"st_size": self.stat[0], "st_mtime_ns": self.stat[1]})()

    def monitor(self, **kw: Any) -> tm.TamperMonitor:
        options: dict[str, Any] = dict(
            paths=PATHS, clock=self.clock, monotonic=self.mono, locate=self._locate,
            driver_state=lambda: self.driver, verify=self._verify,
            fingerprint=lambda: self._value("fingerprint"), baseline=lambda: self._value("baseline"),
            publisher=lambda path: self._value("publisher"), frozen=False, watcher=FakeWatcher(),
            heartbeat=self.heartbeats.append, stat=self.stat_fn, min_gap_seconds=0.0,
        )  # fmt: skip
        options.update(kw)
        return tm.TamperMonitor(TangieConfig(), self.sink, paths=options.pop("paths"), **options)


@pytest.fixture
def w() -> World:
    return World()


def _cycle(w: World, m: tm.TamperMonitor, advance: float = 30.0) -> list[int]:
    before = len(w.sink.obs)
    w.mono.t += advance
    w.clock.advance(advance)
    m.check_once()
    return [o.event_id for o in w.sink.obs[before:]]


def test_cumple_el_protocolo_collector(w: World) -> None:
    m = w.monitor()
    assert isinstance(m, Collector) and m.name == "tamper"
    assert m.health().state == "stopped"
    m.stop()


# --- id 1: ausente ------------------------------------------------------------------------


def test_servicio_y_controlador_ausentes_una_vez_por_transicion(w: World) -> None:
    m = w.monitor()
    w.install, w.driver = None, None
    assert _cycle(w, m) == [1]
    assert "servicio" in w.sink.obs[0].fields["Detail"] and "controlador" in w.sink.obs[0].fields["Detail"]
    assert _cycle(w, m) == [] and _cycle(w, m) == []
    w.install, w.driver = RUNNING, "running"
    assert _cycle(w, m) == []
    w.install, w.driver = None, None
    assert _cycle(w, m) == [1]  # nueva transición
    m.stop()


def test_solo_falta_el_servicio_o_solo_el_controlador(w: World) -> None:
    m = w.monitor()
    w.install, w.driver = None, "running"
    assert _cycle(w, m) == [1]
    detail = w.sink.obs[-1].fields["Detail"]
    assert "servicio" in detail and "controlador" not in detail
    w.install = SysmonInstall("Sysmon64", SYSMON, False, "running", None)
    assert _cycle(w, m) == [1]
    detail = w.sink.obs[-1].fields["Detail"]
    assert "controlador" in detail and "servicio" not in detail
    m.stop()


def test_cambia_la_parte_ausente_emite_de_nuevo(w: World) -> None:
    m = w.monitor()
    w.install, w.driver = None, "running"
    assert _cycle(w, m) == [1]
    w.driver = None
    assert _cycle(w, m) == [1]
    m.stop()


def test_error_al_consultar_el_scm_degrada_pero_no_emite_ni_resetea(w: World) -> None:
    m = w.monitor()
    assert _cycle(w, m) == []
    w.install = LocateError("denegado")
    assert _cycle(w, m) == []
    assert "no se pudo consultar Sysmon" in m._reasons["locate"]
    w.install = RUNNING
    assert _cycle(w, m) == [] and "locate" not in m._reasons
    m.stop()


# --- id 2: no fiable -------------------------------------------------------------------------


def test_binario_no_confiable_se_notifica_una_vez_con_motivo(w: World) -> None:
    w.verdict = _untrusted("hash no permitido", "firma no válida")
    m = w.monitor()
    assert _cycle(w, m) == [2]
    fields = w.sink.obs[0].fields
    assert "hash no permitido; firma no válida" in fields["Detail"] and fields["Path"] == SYSMON
    assert fields["Actual"] == "cdcdcdcdcdcd"
    assert _cycle(w, m) == []
    w.mono.t += 700  # pasa el intervalo de reverificación: mismo veredicto, sin repetir
    assert _cycle(w, m) == []
    w.verdict = _untrusted("otro motivo")
    w.mono.t += 700
    assert _cycle(w, m) == [2]
    w.verdict = _trusted()
    w.mono.t += 700
    assert _cycle(w, m) == []
    w.verdict = _untrusted("hash no permitido", "firma no válida")
    w.mono.t += 700
    assert _cycle(w, m) == [2]  # tras recuperarse vuelve a notificarse
    m.stop()


def test_reverificacion_al_inicio_cada_10_minutos_y_al_cambiar_ruta_o_archivo(w: World) -> None:
    m = w.monitor()
    _cycle(w, m)
    assert w.verify_calls == 1
    for _ in range(5):
        _cycle(w, m)  # 5 x 30 s
    assert w.verify_calls == 1
    w.mono.t += 600
    _cycle(w, m)
    assert w.verify_calls == 2
    w.stat = (2000, 5)  # cambia el tamaño
    _cycle(w, m)
    assert w.verify_calls == 3
    w.stat = (2000, 6)  # cambia la fecha
    _cycle(w, m)
    assert w.verify_calls == 4
    w.install = SysmonInstall("Sysmon64", "C:\\WINDOWS\\Other\\Sysmon64.exe", True, "running", "running")
    _cycle(w, m)
    assert w.verify_calls == 5
    _cycle(w, m)
    assert w.verify_calls == 5
    m.stop()


def test_advertencia_de_hash_no_fijado_degrada_sin_manipulacion(w: World) -> None:
    w.verdict = _trusted(warnings=("hash de Sysmon no fijado en la configuración",))
    m = w.monitor()
    assert _cycle(w, m) == []
    assert "no fijado" in m._reasons["sysmon_warn"]
    w.verdict = _trusted()
    w.mono.t += 700
    _cycle(w, m)
    assert "sysmon_warn" not in m._reasons
    m.stop()


def test_imagepath_invalido_se_notifica_una_vez(w: World) -> None:
    w.install = InvalidImagePathError("Sysmon64", "ruta sin comillas con espacios")
    m = w.monitor()
    assert _cycle(w, m) == [2]
    assert "ImagePath de Sysmon no válido" in w.sink.obs[0].fields["Detail"]
    assert _cycle(w, m) == [] and _cycle(w, m) == []
    assert w.verify_calls == 0
    w.install = RUNNING
    assert _cycle(w, m) == []
    m.stop()


def test_registro_del_proveedor_etw_alterado(w: World) -> None:
    m = w.monitor()
    assert _cycle(w, m) == []
    w.publisher = "ResourceFileName=C:\\Users\\x\\evil.dll"
    assert _cycle(w, m) == [2]
    fields = w.sink.obs[-1].fields
    assert fields["Detail"] == "registro del proveedor ETW de Sysmon alterado"
    assert "evil.dll" in fields["Actual"] and fields["Expected"] == SYSMON
    assert _cycle(w, m) == []
    w.publisher = None
    assert _cycle(w, m) == []
    w.publisher = "otro"
    assert _cycle(w, m) == [2]
    m.stop()


def test_error_leyendo_el_proveedor_etw_degrada(w: World) -> None:
    w.publisher = RegistryError("denegado")
    m = w.monitor()
    assert _cycle(w, m) == []
    assert "proveedor ETW" in m._reasons["publisher"]
    w.publisher = None
    _cycle(w, m)
    assert "publisher" not in m._reasons
    m.stop()


# --- id 3: detenido ----------------------------------------------------------------------------


def test_detenido_una_vez_por_transicion_y_cada_hora(w: World) -> None:
    m = w.monitor()
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "running")
    assert _cycle(w, m) == [3]
    assert "servicio stopped" in w.sink.obs[-1].fields["Detail"]
    assert w.sink.obs[-1].fields["Expected"] == "running"
    for _ in range(10):
        assert _cycle(w, m) == []
    w.mono.t += 3600
    assert _cycle(w, m) == [3]  # repetición horaria
    assert _cycle(w, m) == []
    w.install = RUNNING
    assert _cycle(w, m) == []
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "running")
    assert _cycle(w, m) == [3]  # nueva transición
    m.stop()


def test_controlador_detenido_y_cambio_de_parte_emiten(w: World) -> None:
    m = w.monitor()
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "running", "stopped")
    assert _cycle(w, m) == [3] and "controlador stopped" in w.sink.obs[-1].fields["Detail"]
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "stopped")
    assert _cycle(w, m) == [3]
    m.stop()


def test_estados_de_arranque_no_se_consideran_detenidos(w: World) -> None:
    m = w.monitor()
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "start_pending", "start_pending")
    assert _cycle(w, m) == []
    m.stop()


# --- id 4: deriva ----------------------------------------------------------------------------------


def test_sin_linea_base_solo_degrada(w: World) -> None:
    w.baseline = None
    m = w.monitor()
    assert _cycle(w, m) == []
    assert "sin línea base" in m._reasons["baseline"]
    w.baseline = Baseline(FP, "11" * 32, "2026-11-18T10:00:00+00:00")
    _cycle(w, m)
    assert "baseline" not in m._reasons
    m.stop()


def test_deriva_una_vez_por_huella_distinta(w: World) -> None:
    m = w.monitor()
    assert _cycle(w, m) == []
    w.fingerprint = FP2
    assert _cycle(w, m) == [4]
    fields = w.sink.obs[-1].fields
    assert fields["Expected"] == "aa" * 6 and fields["Actual"] == "bb" * 6
    assert _cycle(w, m) == [] and _cycle(w, m) == []
    w.fingerprint = FP3
    assert _cycle(w, m) == [4]
    w.fingerprint = FP
    assert _cycle(w, m) == []
    w.fingerprint = FP2
    assert _cycle(w, m) == [4]  # tras volver a coincidir, una deriva nueva se notifica
    m.stop()


def test_valor_rules_ausente_es_deriva(w: World) -> None:
    w.fingerprint = None
    m = w.monitor()
    assert _cycle(w, m) == [4]
    assert w.sink.obs[-1].fields["Actual"] == "(ausente)"
    m.stop()


def test_huella_ilegible_degrada_sin_manipulacion(w: World) -> None:
    w.fingerprint = ConfigStateError("denegado")
    m = w.monitor()
    assert _cycle(w, m) == []
    assert "no se pudo leer la configuración activa" in m._reasons["fingerprint"]
    w.fingerprint = FP
    _cycle(w, m)
    assert "fingerprint" not in m._reasons
    m.stop()


def test_linea_base_invalida_o_insegura_emite_id_8_una_vez(w: World) -> None:
    w.baseline = BaselineError("ACL insegura")
    m = w.monitor()
    assert _cycle(w, m) == [8]
    assert w.sink.obs[-1].fields["Path"].endswith("sysmon_baseline.json")
    assert _cycle(w, m) == []
    w.baseline = Baseline(FP, "11" * 32, "2026-11-18T10:00:00+00:00")
    assert _cycle(w, m) == []
    w.baseline = BaselineError("ACL insegura")
    assert _cycle(w, m) == [8]
    m.stop()


def test_sin_sysmon_no_se_comprueba_la_deriva(w: World) -> None:
    w.install, w.driver = None, None
    w.fingerprint = FP2
    m = w.monitor()
    assert _cycle(w, m) == [1]
    m.stop()


# --- id 8: integridad de la instalación -----------------------------------------------------------------


def _open_plain(path: str, root: str) -> Any:
    return open(path, "rb")


def _tree(tmp: Path) -> tuple[Path, Path]:
    install = tmp / "Tangie-EDR"
    resources = install / "resources"
    (resources / "rules").mkdir(parents=True)
    (resources / "sysmon").mkdir()
    (install / "Tangie.exe").write_bytes(b"MZ-1")
    (install / "helper.dll").write_bytes(b"MZ-2")
    (install / "readme.txt").write_bytes(b"ignorado")
    (resources / "rules" / "a.yml").write_text("a", "utf-8")
    (resources / "sysmon" / "tangie-sysmon.xml").write_text("<Sysmon/>", "utf-8")
    (resources / "default_config.json").write_text("{}", "utf-8")
    return install, resources


def _integrity(tmp: Path, **kw: Any) -> tuple[tm.InstallIntegrity, Path, Path]:
    install, resources = _tree(tmp)
    return tm.InstallIntegrity(str(install), str(resources), str(tmp), opener=_open_plain, **kw), install, resources


def test_integridad_modo_desarrollo_no_comprueba_y_lo_indica(w: World) -> None:
    m = w.monitor(frozen=False)
    assert _cycle(w, m) == []
    assert m._reasons["integrity"] == "integridad de la instalación no comprobada (modo desarrollo)"
    assert "modo desarrollo" in m.health().reason
    m.stop()


def test_integridad_fuera_de_program_files_no_se_comprueba(w: World) -> None:
    integ, reason = tm.build_integrity(PATHS, frozen=True, program_files=lambda: "C:\\Program Files")
    assert integ is None and "fuera de Program Files" in reason
    integ, reason = tm.build_integrity(
        TangiePaths("C:\\Program Files\\Tangie-EDR", "C:\\Program Files\\Tangie-EDR\\r", "d", "d", "l", "c", "db"),
        frozen=True, program_files=lambda: "C:\\Program Files",
    )  # fmt: skip
    assert integ is not None and reason == ""
    integ, reason = tm.build_integrity(PATHS, frozen=False)
    assert integ is None and "desarrollo" in reason


def test_integridad_snapshot_al_inicio_y_cambios_cada_10_minutos(w: World, tmp_path: Path) -> None:
    integ, install, resources = _integrity(tmp_path)
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == []  # primera instantánea: no emite
    assert "integrity" not in m._reasons
    (resources / "rules" / "a.yml").write_text("MODIFICADO", "utf-8")
    assert _cycle(w, m, 30) == []  # aún no han pasado 10 minutos
    assert _cycle(w, m, 600) == [8]
    fields = w.sink.obs[-1].fields
    assert fields["Detail"] == "archivo de Tangie modificado"
    assert fields["Path"].endswith("a.yml") and len(fields["Expected"]) == 12 and len(fields["Actual"]) == 12
    assert _cycle(w, m, 600) == []  # el mismo cambio no se repite
    (install / "Tangie.exe").write_bytes(b"MZ-TROYANO")
    (install / "nuevo.dll").write_bytes(b"MZ-9")
    (resources / "default_config.json").unlink()
    emitted = _cycle(w, m, 600)
    assert emitted == [8, 8, 8]
    details = sorted(o.fields["Detail"] for o in w.sink.obs[-3:])
    assert details == ["archivo de Tangie añadido", "archivo de Tangie eliminado", "archivo de Tangie modificado"]
    (install / "readme.txt").write_text("también se vigila", "utf-8")  # SEC-16: todo archivo lleva hash
    assert _cycle(w, m, 600) == [8]
    (install / "readme.txt").write_text("modificado", "utf-8")
    assert _cycle(w, m, 600) == [8]
    m.stop()


def test_integridad_con_manifiesto_entregado(w: World, tmp_path: Path) -> None:
    integ, install, resources = _integrity(tmp_path)
    good = {"Tangie.exe": __import__("hashlib").sha256(b"MZ-1").hexdigest(), "resources/rules/a.yml": "00" * 32}
    (install / "install_manifest.json").write_text(json.dumps({"version": 1, "files": good}), "utf-8")
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == [8]  # a.yml no coincide con lo entregado
    assert w.sink.obs[-1].fields["Path"].endswith("a.yml")
    assert w.sink.obs[-1].fields["Expected"] == "0" * 12
    assert _cycle(w, m, 600) == []
    m.stop()


def test_integridad_manifiesto_entregado_invalido_o_archivo_faltante(w: World, tmp_path: Path) -> None:
    integ, install, resources = _integrity(tmp_path)
    (install / "install_manifest.json").write_text("{no", "utf-8")
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == [8]
    assert "install_manifest.json inválido" == w.sink.obs[-1].fields["Detail"]
    m.stop()
    tmp2 = tmp_path / "otra"
    tmp2.mkdir()
    integ2, install2, _ = _integrity(tmp2)
    (install2 / "install_manifest.json").write_text(
        json.dumps({"version": 1, "files": {"Falta.exe": "11" * 32}}), "utf-8"
    )
    w2 = World()
    m2 = w2.monitor(integrity=integ2)
    assert _cycle(w2, m2) == [8] and w2.sink.obs[-1].fields["Detail"] == "archivo de Tangie eliminado"
    m2.stop()


def test_integridad_permisos_inseguros_se_notifican(w: World, tmp_path: Path) -> None:
    install, resources = _tree(tmp_path)

    def opener(path: str, root: str) -> Any:
        if path.endswith("Tangie.exe"):
            raise InsecurePathError("escribible por Usuarios")
        return open(path, "rb")

    integ = tm.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=opener)
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == [8]
    assert w.sink.obs[-1].fields["Detail"] == "permisos inseguros en un archivo de Tangie"
    assert _cycle(w, m, 600) == []
    m.stop()


def test_integridad_archivo_ilegible_degrada_sin_manipulacion(w: World, tmp_path: Path) -> None:
    install, resources = _tree(tmp_path)

    def opener(path: str, root: str) -> Any:
        if path.endswith("helper.dll"):
            raise PermissionError("bloqueado")
        return open(path, "rb")

    integ = tm.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=opener)
    m = w.monitor(integrity=integ)
    assert _cycle(w, m) == []
    assert "no se pudieron leer" in m._reasons["integrity_io"]
    m.stop()


def test_integridad_archivo_ilegible_al_arrancar_se_vigila_cuando_es_legible(tmp_path: Path) -> None:
    """Un archivo bloqueado al arrancar no queda sin vigilar para siempre."""
    install, resources = _tree(tmp_path)
    blocked = {"on": True}

    def opener(path: str, root: str) -> Any:
        if path.endswith("helper.dll") and blocked["on"]:
            raise PermissionError("bloqueado")
        return open(path, "rb")

    integ = tm.InstallIntegrity(str(install), str(resources), str(tmp_path), opener=opener)
    assert integ.start() == []
    blocked["on"] = False
    assert integ.check() == []  # primera lectura fiable: pasa a ser la referencia
    (install / "helper.dll").write_bytes(b"MZ alterado")
    kinds = [(c.key, c.kind) for c in integ.check()]
    assert any(k.endswith("helper.dll") and kind == "modified" for k, kind in kinds)


def test_integridad_vigila_archivos_de_codigo_ademas_de_binarios() -> None:
    for suffix in (".pyc", ".pyz", ".zip", ".pkg", ".py", ".json", ".yml", ".xml", ".pth"):
        assert suffix in tm_integrity._EXECUTABLE_SUFFIXES


def test_integridad_limita_los_eventos_por_ciclo(w: World, tmp_path: Path) -> None:
    integ, install, resources = _integrity(tmp_path)
    m = w.monitor(integrity=integ)
    _cycle(w, m)
    for i in range(30):
        (resources / "rules" / f"n{i}.yml").write_text(str(i), "utf-8")
    assert _cycle(w, m, 600) == [8] * 21
    assert w.sink.obs[-1].fields["Count"] == "10" and "no detallados" in w.sink.obs[-1].fields["Detail"]
    m.stop()


def test_integridad_tope_de_archivos(tmp_path: Path) -> None:
    integ, _, _ = _integrity(tmp_path, max_files=3)
    collected = integ.collect()
    assert len(collected.hashes) <= 3 and len(collected.listing) == 3 and integ.truncated


# --- id 7 y latido ----------------------------------------------------------------------------------------


def test_downtime_observation() -> None:
    now = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
    assert tm.downtime_observation(None, now) is None
    assert tm.downtime_observation(now - timedelta(seconds=120), now) is None  # justo en el umbral
    assert tm.downtime_observation(now + timedelta(seconds=500), now) is None  # reloj retrocedido
    obs = tm.downtime_observation(now - timedelta(seconds=121), now)
    assert obs is not None and obs.source == "tamper" and obs.event_id == 7
    assert obs.fields["Seconds"] == "121" and obs.fields["Detail"]
    assert set(obs.fields) <= TAMPER_FIELDS
    assert obs.record_id is not None and obs.time_utc == now
    big = tm.downtime_observation(now - timedelta(hours=3), now, threshold_s=3600, record_id=7)
    assert big is not None and big.record_id == 7 and big.fields["Seconds"] == "10800"
    assert tm.downtime_observation(now - timedelta(hours=3), now, threshold_s=4 * 3600) is None
    with pytest.raises(ValueError):
        tm.downtime_observation(datetime(2026, 1, 1), now)


def test_heartbeat_se_invoca_cada_ciclo_y_sus_fallos_se_aislan(w: World) -> None:
    m = w.monitor()
    _cycle(w, m)
    _cycle(w, m)
    assert w.heartbeats == [w.clock.now - timedelta(seconds=30), w.clock.now]

    def boom(_: datetime) -> None:
        raise RuntimeError("disco lleno")

    m2 = w.monitor(heartbeat=boom)
    _cycle(w, m2)
    assert "heartbeat" in "".join(m2._reasons) and m2.check_errors == 1
    m.stop()
    m2.stop()


# --- observaciones, cola y contrapresión -----------------------------------------------------------------------


def test_observaciones_validas_con_record_id_monotono_y_uids_unicos(w: World) -> None:
    w.install, w.driver = None, None
    m = w.monitor()
    _cycle(w, m)
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "stopped")
    w.verdict = _untrusted("x")
    w.fingerprint = FP2
    w.publisher = "otro"
    _cycle(w, m)
    obs = w.sink.obs
    assert sorted(o.event_id for o in obs) == [1, 2, 2, 3, 4]
    assert all(o.source == "tamper" and set(o.fields) <= TAMPER_FIELDS and o.fields["Detail"] for o in obs)
    rids = [o.record_id for o in obs]
    assert rids == sorted(rids) and len(set(rids)) == len(rids)
    assert rids[0] > int(w.clock.now.timestamp() * 1000) - 120_000  # sembrado con la hora en ms
    assert len({o.event_uid() for o in obs}) == len(obs)
    h = m.health()
    assert h.events == 5 and h.last_event_utc == obs[-1].time_utc
    m.stop()


def test_cada_observacion_del_monitor_activa_una_regla_incluida(w: World, tmp_path: Path) -> None:
    from tangie.common import acl
    from tangie.detection.loader import load_rules
    from tangie.detection.categorize import describe

    resources = Path(__file__).resolve().parent.parent / "tangie" / "resources"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(acl, "_check_sd", lambda sd, label: None)
        shipped = load_rules(str(resources / "rules"), str(resources))
    integ, install, resources_dir = _integrity(tmp_path)
    (install / "install_manifest.json").write_text(
        json.dumps({"version": 1, "files": {"Tangie.exe": "00" * 32}}), "utf-8"
    )
    w.install, w.driver = None, None
    m = w.monitor(integrity=integ)
    _cycle(w, m)
    w.install = SysmonInstall("Sysmon64", SYSMON, True, "stopped", "stopped")
    w.verdict = _untrusted("x")
    w.fingerprint = FP2
    w.publisher = "otro"
    _cycle(w, m)
    gap = tm.downtime_observation(w.clock.now - timedelta(minutes=10), w.clock.now)
    assert gap is not None
    observed = [*w.sink.obs, gap]
    assert {o.event_id for o in observed} == {1, 2, 3, 4, 7, 8}
    for obs in observed:
        rules = [
            r for r in shipped.ruleset.rules
            if r.rule.source == "tamper" and obs.event_id in r.rule.event_ids
        ]  # fmt: skip
        assert rules and all(r.matches(obs) for r in rules), obs.event_id
        assert describe(obs).title_es and not describe(obs).title_es.startswith("Evento ")
    m.stop()


def test_contrapresion_reintenta_en_orden_sin_perder_ni_duplicar(w: World) -> None:
    m = w.monitor()
    w.sink.accept = False
    w.install, w.driver = None, None
    assert _cycle(w, m) == []
    assert w.sink.refused == 1 and m.health().backpressure_waits == 1 and m.health().events == 0
    assert _cycle(w, m) == [] and w.sink.refused == 2  # sigue pendiente; no se emite otra
    w.sink.accept = True
    assert _cycle(w, m) == [1]
    assert _cycle(w, m) == []
    m.stop()


def test_el_destino_que_falla_degrada_y_se_reintenta(w: World) -> None:
    m = w.monitor()
    w.sink.error = RuntimeError("cola rota")
    w.install, w.driver = None, None
    assert _cycle(w, m) == []
    assert "destino" in m._reasons["sink"]
    w.sink.error = None
    assert _cycle(w, m) == [1] and "sink" not in m._reasons
    m.stop()


def test_cola_local_desborda_descartando_lo_mas_antiguo_y_contandolo(w: World) -> None:
    m = w.monitor()
    for i in range(tm.MAX_PENDING + 5):
        m._emit(1, {"Detail": f"n{i}"})
    assert len(m._pending) == tm.MAX_PENDING
    assert m.health().synthetic_dropped == 5
    assert m._pending[0].fields["Detail"] == "n5"
    m.stop()


# --- aislamiento de excepciones ----------------------------------------------------------------------------------


def test_una_comprobacion_que_falla_no_impide_las_demas_y_se_cuenta(w: World) -> None:
    w.verdict = RuntimeError("fallo al verificar")
    w.fingerprint = FP2
    m = w.monitor()
    assert _cycle(w, m) == [4]  # la deriva se detecta aunque la verificación falle
    assert m.check_errors == 1 and "binary" in " ".join(m._reasons)
    assert "falló" in m.health().reason
    assert _cycle(w, m) == [] and m.check_errors == 2
    assert "2 veces" in m._reasons["check_binary"]
    w.verdict = _trusted()
    _cycle(w, m)
    assert "check_binary" not in m._reasons
    m.stop()


def test_excepcion_inesperada_en_locate_se_aisla(w: World) -> None:
    w.install = RuntimeError("inesperado")
    m = w.monitor()
    assert _cycle(w, m) == []
    assert m.check_errors >= 1
    w.install = RUNNING
    _cycle(w, m)
    assert "check_install" not in m._reasons
    m.stop()


# --- hilo, parada acotada y notificaciones del registro ---------------------------------------------------------------


def _wait_for(predicate: Any, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_hilo_inicia_comprueba_y_se_detiene_de_forma_acotada(w: World) -> None:
    w.install, w.driver = None, None
    m = w.monitor()
    m.start()
    with pytest.raises(RuntimeError):
        m.start()
    assert _wait_for(lambda: w.sink.ids() == [1])
    assert m.health().state in ("running", "degraded")
    started = time.monotonic()
    m.stop(timeout=5.0)
    assert time.monotonic() - started < 3.0
    assert m.health().state == "stopped"
    assert m._thread is not None and not m._thread.is_alive()
    assert m._watcher.closed  # type: ignore[attr-defined]
    m.stop()  # idempotente


def test_parada_acotada_aunque_una_comprobacion_este_bloqueada(w: World) -> None:
    release = threading.Event()
    entered = threading.Event()

    def blocking_locate() -> Any:
        entered.set()
        release.wait(10)
        return RUNNING

    m = w.monitor(locate=blocking_locate)
    m.start()
    assert entered.wait(5)
    started = time.monotonic()
    m.stop(timeout=0.3)
    assert time.monotonic() - started < 2.0
    assert "no terminó a tiempo" in m._reasons["stop"]
    release.set()
    thread = m._thread
    assert thread is not None
    thread.join(5)
    assert not thread.is_alive()
    m.stop()


def test_una_notificacion_del_registro_adelanta_la_comprobacion(w: World) -> None:
    evt = win32event.CreateEvent(None, False, False, None)
    watcher = FakeWatcher([evt])
    cfg_interval = 3600  # sin notificación no habría segundo ciclo
    options = dict(paths=PATHS, watcher=watcher)
    m = tm.TamperMonitor(
        _config_with_interval(cfg_interval), w.sink, clock=w.clock, monotonic=time.monotonic,
        locate=w._locate, driver_state=lambda: w.driver, verify=w._verify,
        fingerprint=lambda: w.fingerprint, baseline=lambda: w.baseline, publisher=lambda p: None,
        frozen=False, min_gap_seconds=0.0, stat=w.stat_fn, **options,
    )  # fmt: skip
    m.start()
    try:
        assert _wait_for(lambda: m.cycles >= 1)
        time.sleep(0.2)
        assert m.cycles == 1
        w.install, w.driver = None, None
        win32event.SetEvent(evt)
        assert _wait_for(lambda: m.cycles >= 2)
        assert m.wakeups == 1 and watcher.consumed == [0]
        assert _wait_for(lambda: w.sink.ids() == [1])
    finally:
        m.stop(timeout=5.0)
        evt.Close()


def _config_with_interval(seconds: int) -> TangieConfig:
    return TangieConfig.model_validate({"collectors": {"tamper_interval_seconds": seconds}})


class _FakeWin:
    """Delega en win32event salvo la espera múltiple, que registra y devuelve lo programado."""

    def __init__(self, result: int) -> None:
        self.result = result
        self.calls: list[tuple[list[Any], bool, int]] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(win32event, name)

    def WaitForMultipleObjects(self, handles: list[Any], wait_all: bool, ms: int) -> int:
        self.calls.append((list(handles), wait_all, ms))
        return self.result


def test_sin_notificaciones_se_sondea_por_intervalo(w: World) -> None:
    fake = _FakeWin(win32event.WAIT_TIMEOUT)
    watcher = FakeWatcher([], failed=True)
    m = w.monitor(win=fake, watcher=watcher)
    assert m._wait() is False  # vence el intervalo: se sigue comprobando
    assert len(fake.calls) == 6  # 30 s en tramos de 5 s (sondeo barato del estado entre tramos)
    handles, wait_all, ms = fake.calls[0]
    assert len(handles) == 1 and wait_all is False and ms == 5_000
    assert "se consulta por intervalo" in m._reasons["watch"]
    assert watcher.refreshes == 1
    m._pending.append(object())  # type: ignore[arg-type]
    m._wait()
    assert fake.calls[-1][2] == int(tm.RETRY_PENDING_SECONDS * 1000) and len(fake.calls) == 7
    m._pending.clear()
    m.stop()


def test_espera_con_parada_notificacion_o_error(w: World) -> None:
    evt = win32event.CreateEvent(None, False, False, None)
    watcher = FakeWatcher([evt])
    fake = _FakeWin(win32event.WAIT_OBJECT_0)
    m = w.monitor(win=fake, watcher=watcher)
    assert m._wait() is True  # índice 0 = parada
    fake.result = win32event.WAIT_OBJECT_0 + 1
    m._sleep = lambda s: False  # type: ignore[method-assign]
    assert m._wait() is False and watcher.consumed == [0] and m.wakeups == 1
    fake.result = win32event.WAIT_FAILED
    assert m._wait() is False
    m.stop()
    evt.Close()


# --- RegistryWatcher ------------------------------------------------------------------------------------------------------


class FakeKey:
    def __init__(self) -> None:
        self.closed = False

    def Close(self) -> None:
        self.closed = True


class FakeEvt(FakeKey):
    pass


class FakeApi:
    def __init__(self) -> None:
        self.missing: set[str] = set()
        self.denied: set[str] = set()
        self.notify_fail = False
        self.keys: dict[str, FakeKey] = {}
        self.notifies: list[tuple[str, bool]] = []

    def RegOpenKeyEx(self, hive: int, subkey: str, opts: int, access: int) -> FakeKey:
        if subkey in self.missing:
            raise pywintypes.error(2, "RegOpenKeyEx", "no existe")
        if subkey in self.denied:
            raise pywintypes.error(5, "RegOpenKeyEx", "denegado")
        key = FakeKey()
        self.keys[subkey] = key
        return key

    def RegNotifyChangeKeyValue(self, key: Any, subtree: bool, flt: int, evt: Any, asynchronous: bool) -> None:
        assert asynchronous is True and flt == 0xF
        if self.notify_fail:
            raise pywintypes.error(6, "RegNotifyChangeKeyValue", "identificador no válido")
        self.notifies.append(("n", subtree))


class FakeEventApi:
    def __init__(self) -> None:
        self.created: list[FakeEvt] = []

    def CreateEvent(self, *args: Any) -> FakeEvt:
        evt = FakeEvt()
        self.created.append(evt)
        return evt


def _watcher(api: FakeApi, ev: FakeEventApi, mono: Mono, targets: Any = (("A", False), ("B", True))) -> tm.RegistryWatcher:
    return tm.RegistryWatcher(targets, api=api, event=ev, retry_seconds=60.0, monotonic=mono)


def test_vigilante_registra_rearma_y_cierra() -> None:
    api, ev, mono = FakeApi(), FakeEventApi(), Mono(0.0)
    wt = _watcher(api, ev, mono)
    wt.refresh()
    assert wt.active == 2 and not wt.failed and len(wt.handles()) == 2
    assert api.notifies == [("n", False), ("n", True)]
    wt.consume(1)
    assert api.notifies[-1] == ("n", True) and wt.active == 2
    wt.consume(7)  # índice fuera de rango: se ignora
    wt.close()
    assert all(k.closed for k in api.keys.values()) and all(e.closed for e in ev.created)
    assert wt.handles() == []
    wt.refresh()  # tras cerrar no registra nada
    assert wt.active == 0


def test_vigilante_claves_ausentes_se_reintentan_cada_minuto() -> None:
    api, ev, mono = FakeApi(), FakeEventApi(), Mono(0.0)
    api.missing = {"A", "B"}
    wt = _watcher(api, ev, mono)
    wt.refresh()
    assert wt.active == 0 and not wt.failed  # ausente no es un fallo
    api.missing = set()
    mono.t = 30.0
    wt.refresh()
    assert wt.active == 0  # aún no toca reintentar
    mono.t = 61.0
    wt.refresh()
    assert wt.active == 2
    wt.close()


def test_vigilante_acceso_denegado_o_fallo_de_registro_marca_failed_y_limpia() -> None:
    api, ev, mono = FakeApi(), FakeEventApi(), Mono(0.0)
    api.denied = {"A"}
    wt = _watcher(api, ev, mono, targets=(("A", False),))
    wt.refresh()
    assert wt.failed and wt.active == 0
    wt.close()

    api2, ev2 = FakeApi(), FakeEventApi()
    api2.notify_fail = True
    wt2 = _watcher(api2, ev2, Mono(0.0), targets=(("A", False),))
    wt2.refresh()
    assert wt2.failed and wt2.active == 0
    assert all(k.closed for k in api2.keys.values()) and all(e.closed for e in ev2.created)


def test_vigilante_si_falla_el_rearme_cierra_la_clave_y_reintenta_luego() -> None:
    api, ev, mono = FakeApi(), FakeEventApi(), Mono(0.0)
    wt = _watcher(api, ev, mono, targets=(("A", False),))
    wt.refresh()
    api.notify_fail = True
    wt.consume(0)
    assert wt.active == 0 and api.keys["A"].closed
    api.notify_fail = False
    mono.t = 100.0
    wt.refresh()
    assert wt.active == 1
    wt.close()


def test_vigilante_real_sobre_el_registro_es_de_solo_lectura() -> None:
    wt = tm.RegistryWatcher(
        (("SYSTEM\\CurrentControlSet\\Services\\EventLog", False), ("SOFTWARE\\Tangie-No-Existe", False))
    )
    try:
        wt.refresh()
        if wt.failed:
            pytest.skip("no se pudo registrar la notificación del registro en esta cuenta")
        assert wt.active == 1 and len(wt.handles()) == 1
        assert win32event.WaitForMultipleObjects(wt.handles(), False, 50) == win32event.WAIT_TIMEOUT
    finally:
        wt.close()
