"""Núcleo del servicio (H1g) con dobles: arranque, alertas de arranque, supervisión, salud y parada."""

from __future__ import annotations

import os
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from service_support import (
    SYSMON_CHANNEL,
    T0,
    Clock,
    CollectorFactory,
    Env,
    FakeCollector,
    Mono,
    paths_for,
)
from tangie.collectors.base import CollectorHealth
from tangie.common import acl
from tangie.common.acl import InsecurePathError
from tangie.common.config import (
    CollectorsConfig,
    ConfigError,
    DetectionConfig,
    NetworkConfig,
    StorageConfig,
    TangieConfig,
    load_config,
)
from tangie.detection.loader import LoadResult, RejectedRule, RuleLoadError, load_rules
from tangie.service import core as core_mod
from tangie.service.core import (
    AlertGate,
    ServiceCore,
    StageError,
    ValidatorPool,
    enabled_collectors,
    stage_dev_rules,
)
from tangie.storage.commands import Heartbeat, RunRetention, SetServiceState
from tangie.storage.db import OpenReport
from tangie.storage.retention import PurgeReport, RetentionReport, SizeReport

ROOT = Path(__file__).resolve().parent.parent
RESOURCES = ROOT / "tangie" / "resources"


@pytest.fixture(scope="module")
def shipped() -> LoadResult:
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(acl, "_check_sd", lambda sd, label: None)
        return load_rules(str(RESOURCES / "rules"), str(RESOURCES))


def cfg(*only: str, **extra) -> TangieConfig:
    flags = dict(
        sysmon=False, security=False, system=False, defender=False, powershell=False,
        arp=False, persistence=False, tamper=False,
    )  # fmt: skip
    for name in only:
        flags[name] = True
    return TangieConfig(collectors=CollectorsConfig(**flags), **extra)


class Rig:
    def __init__(self, env: Env, config: TangieConfig, makers: dict | None = None, *, frozen: bool = True) -> None:
        self.env = env
        self.mono = Mono()
        self.clock = Clock()
        self.core = ServiceCore(
            paths_for("C:\\PD"),
            config,
            clock=self.clock,
            mono=self.mono,
            deps=env.deps(),
            makers=makers,
            frozen=frozen,
            tick_seconds=0.01,
        )

    @property
    def writer(self):
        return self.env.writer

    def start(self) -> "Rig":
        self.core.startup()
        self.core._start_collectors()
        return self

    def tick(self, advance: float = 6.0) -> None:
        self.mono.advance(advance)
        self.core.tick()


def rig(env: Env | None = None, config: TangieConfig | None = None, makers: dict | None = None, **kw) -> Rig:
    return Rig(env or Env(), config or cfg("tamper"), makers, **kw)


def alert_ids(env: Env) -> list[str]:
    return [a.rule_id for a in env.writer.alerts()]


# --------------------------------------------------------------------- arranque
def test_orden_de_arranque() -> None:
    env = Env()
    r = rig(env, config=None)  # sin configuración: se carga con load_config
    r.core._config = None
    r.core.startup()
    calls = env.calls
    order = [
        "secure C:\\PD\\Tangie-EDR", "secure C:\\PD\\Tangie-EDR\\data", "secure C:\\PD\\Tangie-EDR\\logs",
        "verify_tree C:\\PD\\Tangie-EDR", "logging tangie", "load_config", "make_writer", "load_rules", "open_read",
    ]  # fmt: skip
    positions = [calls.index(x) for x in order]
    assert positions == sorted(positions)
    assert all(root == "C:\\PD" for _, root in env.secured)
    assert env.writer.log[0] == "writer.start"
    assert calls.count("logging tangie") == 2  # primero INFO, luego el nivel de la configuración
    r.core.shutdown(5.0)


def test_el_escritor_se_configura_con_la_configuracion() -> None:
    env = Env()
    config = cfg("tamper", storage=StorageConfig(batch_size=7, queue_size=555, max_db_mb=77))
    r = rig(env, config)
    r.core.startup()
    kw = env.writer.kwargs
    assert kw["batch_size"] == 7 and kw["queue_size"] == 555 and kw["max_db_mb"] == 77
    assert kw["dedup_window_seconds"] == 300
    r.core.shutdown(5.0)


@pytest.mark.parametrize("bad", ["C:\\PD\\Tangie-EDR", "C:\\PD\\Tangie-EDR\\data", "C:\\PD\\Tangie-EDR\\logs"])
def test_un_directorio_existente_inseguro_se_rechaza_sin_arrancar_nada(bad: str) -> None:
    env = Env()
    env.insecure = {bad}
    r = rig(env)
    with pytest.raises(InsecurePathError):
        r.core.startup()
    assert "make_writer" not in env.calls and "logging tangie" not in env.calls and "load_config" not in env.calls
    assert r.core.writer is None


def test_configuracion_ausente_usa_los_valores_por_defecto_y_nunca_desactiva_la_verificacion(tmp_path: Path) -> None:
    env = Env()
    deps = env.deps()
    deps.load_config = load_config  # la función real: el archivo no existe
    core = ServiceCore(paths_for(str(tmp_path)), None, deps=deps, makers={}, frozen=True)
    core.startup()
    assert core.config == TangieConfig()
    core.shutdown(5.0)


def test_configuracion_invalida_impide_arrancar() -> None:
    env = Env()
    deps = env.deps()

    def broken(path: str, *, root: str | None):
        raise ConfigError("mala")

    deps.load_config = broken
    core = ServiceCore(paths_for("C:\\PD"), None, deps=deps, frozen=True)
    with pytest.raises(ConfigError):
        core.startup()
    assert "make_writer" not in env.calls


def test_fallo_de_apertura_posterior_cierra_el_escritor() -> None:
    env = Env()
    deps = env.deps()

    def boom(*a, **k):
        raise RuntimeError("fallo")

    deps.open_read = boom
    core = ServiceCore(paths_for("C:\\PD"), cfg("tamper"), deps=deps, frozen=True)
    with pytest.raises(RuntimeError):
        core.startup()
    assert env.writer.log == ["writer.start", "writer.close"] and core.writer is None


def test_modo_desarrollo_carga_una_copia_segura_de_las_reglas() -> None:
    env = Env()
    rig(env, frozen=False).core.startup()
    assert env.staged == ["C:\\PD"] and env.rules_args[0][:2] == ("dev-rules", "C:\\PD")


def test_modo_congelado_carga_las_reglas_desde_la_instalacion() -> None:
    env = Env()
    r = rig(env, frozen=True)
    r.core.startup()
    p = r.core.paths
    assert env.rules_args[0][:2] == (os.path.join(p.resources_dir, "rules"), p.install_dir)
    assert not env.staged


def test_los_ids_desactivados_llegan_al_cargador() -> None:
    env = Env()
    rig(env, cfg("tamper", detection=DetectionConfig(disabled_rule_ids=("TG-PRC-003",)))).core.startup()
    assert env.rules_args[0][2] == ("TG-PRC-003",)


# ---------------------------------------------------------------- estado guardado
def test_el_estado_guardado_llega_a_los_fabricantes_de_colectores() -> None:
    env = Env()
    env.state_rows = {
        "last_seen": (T0 - timedelta(seconds=30)).isoformat(),
        "persistence_learned_kinds": "run_key,service",
        "network_learned": "1",
    }
    env.tables = {
        "bookmarks": [(SYSMON_CHANNEL, "<Bookmark/>")],
        "devices": [("192.168.1.2", "aa:bb:cc:dd:ee:ff", "pc")],
        "items": [("service", "Spooler", "a" * 64)],
    }
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    st = maker.contexts[0].state
    assert st.learned_kinds == {"run_key", "service"} and st.network_learned
    assert st.bookmarks == {SYSMON_CHANNEL: "<Bookmark/>"}
    assert st.devices == {"192.168.1.2": ("aa:bb:cc:dd:ee:ff", "pc")}
    assert st.items == {("service", "Spooler"): "a" * 64}
    assert maker.contexts[0].sink is r.core.pipeline
    r.core.shutdown(5.0)


@pytest.mark.parametrize("value", ["no-es-fecha", "2026-03-01T12:00:00", ""])
def test_un_ultimo_latido_ilegible_se_trata_como_ausente(value: str) -> None:
    env = Env()
    env.state_rows = {"last_seen": value}
    r = rig(env)
    r.core.startup()
    assert r.core.state.last_seen is None and "el servicio de Tangie estuvo inactivo" not in env.writer.tamper_details()


# -------------------------------------------------------------- alertas de arranque
def test_hueco_de_latido_genera_tamper_7(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    env.state_rows = {"last_seen": (T0 - timedelta(minutes=10)).isoformat()}
    r = rig(env)
    r.core.startup()
    ev = [e for e in env.writer.events() if e.event.source == "tamper"]
    assert [e.event.title for e in ev] == ["Interrupción del servicio de Tangie"]
    assert ev[0].event.details["Seconds"] == "600"
    assert alert_ids(env) == ["TG-TMP-006"]
    assert env.writer.alerts()[0].is_tamper


def test_latido_reciente_no_genera_alerta(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    env.state_rows = {"last_seen": (T0 - timedelta(seconds=60)).isoformat()}
    rig(env).core.startup()
    assert not env.writer.items


def test_base_dañada_y_recreada_genera_tamper_8(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    env.writer.open_report = OpenReport(True, "malformed", "C:\\PD\\Tangie-EDR\\data\\tangie.db.corrupt-20260301T120000Z", 1)
    rig(env).core.startup()
    assert env.writer.tamper_details() == ["base de datos dañada y recreada"]
    assert alert_ids(env) == ["TG-TMP-007"]
    assert env.writer.events()[0].event.details["Path"] == "tangie.db.corrupt-20260301T120000Z"


def test_reglas_rechazadas_generan_tamper_8_con_el_numero(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = LoadResult(shipped.ruleset, (RejectedRule("a.yml", "x"), RejectedRule("regex_manifest.json", "y")))
    rig(env).core.startup()
    assert env.writer.tamper_details() == ["reglas de detección rechazadas: 2"]
    assert alert_ids(env) == ["TG-TMP-007"]


def test_error_al_cargar_las_reglas_no_impide_arrancar_y_se_alerta() -> None:
    env = Env()
    env.load_result = RuleLoadError("no se pudo listar")
    r = rig(env)
    r.core.startup()
    assert env.writer.tamper_details() == ["reglas de detección rechazadas: no se pudieron cargar"]
    assert r.core.engine.health().rules_loaded == 0


def test_reglas_de_manipulacion_desactivadas_por_configuracion(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    config = cfg("tamper", detection=DetectionConfig(disabled_rule_ids=("TG-TMP-004", "TG-TMP-001")))
    rig(env, config).core.startup()
    assert env.writer.tamper_details() == ["reglas de manipulación desactivadas por configuración"]
    event = env.writer.events()[0].event
    assert event.details["Count"] == "2" and "TG-TMP-004" in event.details["Actual"]
    assert alert_ids(env) == ["TG-TMP-007"]


def test_sin_problemas_no_hay_alertas_de_arranque(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    rig(env).core.startup()
    assert not env.writer.items


def test_alertas_de_arranque_con_contrapresion_se_reintentan() -> None:
    env = Env()
    env.writer.open_report = OpenReport(True, "x", "q", 1)
    env.writer.verdict = lambda item: "rejected"
    r = rig(env)
    r.core.startup()
    assert not env.writer.items and len(r.core._pending_obs) == 1
    env.writer.verdict = lambda item: "accepted"
    r.core.tick()
    assert not r.core._pending_obs and env.writer.tamper_details() == ["base de datos dañada y recreada"]


# ---------------------------------------------------------------------- colectores
def test_solo_se_crean_los_colectores_activos() -> None:
    assert enabled_collectors(TangieConfig()) == [
        "evtlog-sysmon", "evtlog-security", "evtlog-system", "evtlog-defender", "evtlog-powershell",
        "tamper", "arp", "persistence",
    ]  # fmt: skip
    assert enabled_collectors(cfg("security", "persistence")) == ["evtlog-security", "persistence"]
    assert enabled_collectors(TangieConfig(network=NetworkConfig(enabled=False))) == [
        "evtlog-sysmon", "evtlog-security", "evtlog-system", "evtlog-defender", "evtlog-powershell",
        "tamper", "persistence",
    ]  # fmt: skip
    assert enabled_collectors(cfg()) == []


def test_arranque_y_parada_de_los_colectores_en_orden_inverso() -> None:
    log: list[str] = []
    makers = {n: CollectorFactory(n, log) for n in ("evtlog-security", "tamper", "persistence")}
    r = rig(config=cfg("security", "tamper", "persistence"), makers=makers).start()
    assert log == ["start evtlog-security", "start tamper", "start persistence"]
    log.clear()
    report = r.core.shutdown(10.0)
    assert log == ["stop persistence", "stop tamper", "stop evtlog-security"]
    assert report.clean and not report.stuck


def test_el_validador_compartido_sobrevive_al_cierre_del_colector() -> None:
    closed: list[int] = []

    class Real:
        def __init__(self, spec) -> None:
            self.spec = spec

        def close(self) -> None:
            closed.append(1)

        def check(self) -> str:
            return "ok"

    pool = ValidatorPool(factory=Real)
    a, b = pool.get(SYSMON_CHANNEL), pool.get(SYSMON_CHANNEL)
    assert a is b and a.check() == "ok"
    a.close()  # lo que hace el colector al terminar
    assert closed == []
    assert pool.get("Canal desconocido") is None
    pool.close()
    pool.close()
    assert closed == [1]


def test_colector_muerto_se_reinicia_con_el_estado_y_marcadores_recientes() -> None:
    env = Env()
    env.tables = {"bookmarks": [(SYSMON_CHANNEL, "<Viejo/>")]}
    maker = CollectorFactory("evtlog-sysmon")
    r = rig(env, cfg("sysmon"), {"evtlog-sysmon": maker}).start()
    first = maker.last
    first.state = "failed"
    env.tables = {"bookmarks": [(SYSMON_CHANNEL, "<Nuevo/>")]}  # lo que el escritor confirmó mientras tanto
    r.tick()
    assert len(maker.instances) == 2 and maker.last is not first and maker.last.started == 1
    assert first.stopped  # el muerto se limpió
    assert maker.contexts[1].state.bookmarks[SYSMON_CHANNEL] == "<Nuevo/>"
    assert "writer.flush" in env.writer.log
    assert env.writer.cleared == [SYSMON_CHANNEL]
    assert r.core.health().restarts == {"evtlog-sysmon": 1}
    r.core.shutdown(5.0)


def test_un_colector_detenido_sin_orden_tambien_se_reinicia() -> None:
    maker = CollectorFactory("tamper")
    r = rig(makers={"tamper": maker}).start()
    maker.last.state = "stopped"
    r.tick()
    assert len(maker.instances) == 2
    r.core.shutdown(5.0)


def test_tope_de_reinicios_5_cada_10_minutos_y_se_avisa_una_vez() -> None:
    env = Env()
    maker = CollectorFactory("tamper", dies=True)
    r = rig(env, makers={"tamper": maker}).start()
    maker.instances[0].state = "failed"
    for _ in range(5):
        r.tick(10.0)
    assert len(maker.instances) == 1 + 5 and not r.core.health().gave_up
    r.tick(10.0)  # el sexto reinicio dentro de la ventana no se hace
    assert len(maker.instances) == 6 and r.core.health().gave_up == ("tamper",)
    details = env.writer.tamper_details()
    assert details == ["colector detenido: se agotaron los reinicios"]
    assert env.writer.events()[-1].event.details["Channel"] == "tamper"
    for _ in range(10):  # ya no se intenta ni se vuelve a avisar
        r.tick(10.0)
    assert len(maker.instances) == 6 and len(env.writer.tamper_details()) == 1
    r.core.shutdown(5.0)


def test_la_ventana_de_reinicios_se_vacia_con_el_tiempo() -> None:
    maker = CollectorFactory("tamper", dies=True)
    r = rig(makers={"tamper": maker}).start()
    maker.instances[0].state = "failed"
    for _ in range(5):
        r.tick(10.0)
    r.tick(700.0)  # fuera de la ventana de 10 min: vuelve a haber margen
    assert len(maker.instances) == 7 and not r.core.health().gave_up
    r.core.shutdown(5.0)


def test_un_colector_que_no_arranca_se_reintenta_y_cuenta() -> None:
    calls = {"n": 0}

    def flaky(ctx):
        calls["n"] += 1
        if calls["n"] < 3:
            raise RuntimeError("no arranca")
        return FakeCollector("tamper")

    r = rig(makers={"tamper": flaky}).start()
    assert r.core.slots[0].instance is None
    r.tick()
    r.tick()
    assert r.core.slots[0].instance is not None and calls["n"] == 3
    r.core.shutdown(5.0)


def test_relee_el_canal_cuando_se_perdio_un_evento_por_presion_dura_y_ya_bajo() -> None:
    env = Env()
    maker = CollectorFactory("evtlog-sysmon")
    r = rig(env, cfg("sysmon"), {"evtlog-sysmon": maker}).start()
    env.writer.tainted = {SYSMON_CHANNEL}
    env.writer.pressure_level = 2
    r.tick()
    assert len(maker.instances) == 1  # mientras haya presión dura no se relee
    env.writer.pressure_level = 0
    r.tick()
    assert len(maker.instances) == 2 and env.writer.cleared == [SYSMON_CHANNEL]
    assert maker.instances[0].stopped and r.core.health().restarts == {"evtlog-sysmon": 0}  # no cuenta como fallo
    env.writer.tainted = {SYSMON_CHANNEL}
    r.tick(10.0)
    assert len(maker.instances) == 2  # como mucho una relectura por minuto
    r.tick(60.0)
    assert len(maker.instances) == 3
    r.core.shutdown(5.0)


# ------------------------------------------------------- latido, retención, estado
def retention_report(more: bool) -> RetentionReport:
    return RetentionReport(
        PurgeReport(0, 0, 0, 0, more_pending=more),
        SizeReport(False, 0, 0, 0, 0, 0, more_pending=False),
    )


def retention_cmds(env: Env) -> list[RunRetention]:
    return [c for c in env.writer.commands if isinstance(c, RunRetention)]


def test_latido_inmediato_y_cada_60_segundos() -> None:
    env = Env()
    r = rig(env).start()
    r.core.tick()
    beats = lambda: [c for c in env.writer.commands if isinstance(c, Heartbeat)]  # noqa: E731
    assert len(beats()) == 1 and beats()[0].now == T0
    r.tick(30.0)
    assert len(beats()) == 1
    r.tick(31.0)
    assert len(beats()) == 2
    r.core.shutdown(5.0)


def test_retencion_a_los_30_segundos_y_luego_segun_el_intervalo_configurado() -> None:
    env = Env()
    env.writer.command_results = lambda cmd: retention_report(False)
    r = rig(env, cfg("tamper", storage=StorageConfig(retention_interval_minutes=10))).start()
    r.core.tick()
    assert not retention_cmds(env)
    r.tick(31.0)
    r.core.tick()  # recoge el resultado
    assert len(retention_cmds(env)) == 1 and retention_cmds(env)[0].budget_seconds == 0.5
    r.tick(599.0)
    assert len(retention_cmds(env)) == 1
    r.tick(2.0)
    assert len(retention_cmds(env)) == 2
    r.core.shutdown(5.0)


def test_retencion_se_repite_a_los_5_segundos_mientras_quede_trabajo() -> None:
    env = Env()
    results = iter([retention_report(True), retention_report(True), retention_report(False)])
    env.writer.command_results = lambda cmd: next(results) if isinstance(cmd, RunRetention) else True
    r = rig(env).start()
    r.tick(31.0)  # lanza
    r.tick(0.0)  # recoge: more_pending -> +5 s
    assert len(retention_cmds(env)) == 1
    r.tick(5.0)
    assert len(retention_cmds(env)) == 2
    r.tick(0.0)
    r.tick(5.0)
    assert len(retention_cmds(env)) == 3
    r.tick(0.0)  # el último ya no tiene trabajo pendiente: vuelve al intervalo normal
    r.tick(5.0)
    assert len(retention_cmds(env)) == 3
    r.core.shutdown(5.0)


def test_la_presion_de_espacio_adelanta_la_retencion_con_un_minuto_entre_intentos() -> None:
    env = Env()
    env.writer.command_results = lambda cmd: retention_report(False)
    r = rig(env).start()
    env.writer.pressure_level = 1
    r.core.tick()
    assert len(retention_cmds(env)) == 1  # sin esperar a los 30 s
    r.tick(0.0)
    r.tick(20.0)
    assert len(retention_cmds(env)) == 1
    r.tick(41.0)
    assert len(retention_cmds(env)) == 2
    r.core.shutdown(5.0)


def test_fallo_de_retencion_se_reintenta_en_cinco_minutos() -> None:
    env = Env()
    env.writer.command_error = RuntimeError("x")
    r = rig(env).start()
    r.tick(31.0)
    r.tick(0.0)
    r.tick(200.0)
    assert len(retention_cmds(env)) == 1
    r.tick(101.0)
    assert len(retention_cmds(env)) == 2
    r.core.shutdown(5.0)


def test_el_aprendizaje_se_persiste_solo_cuando_cambia() -> None:
    env = Env()
    maker = CollectorFactory("persistence")
    r = rig(env, cfg("persistence"), {"persistence": maker}).start()
    state = lambda: [c for c in env.writer.commands if isinstance(c, SetServiceState)]  # noqa: E731
    r.tick()
    assert not state()  # nada aprendido aún
    maker.last.learned_kinds = frozenset({"service", "run_key"})
    r.tick()
    assert [(c.key, c.value) for c in state()] == [("persistence_learned_kinds", "run_key,service")]
    r.tick()
    assert len(state()) == 1  # sin cambios: no se repite
    maker.last.learned_kinds = frozenset({"service", "run_key", "wmi_subscription"})
    r.tick()
    assert state()[-1].value == "run_key,service,wmi_subscription"
    env.writer.command_error = RuntimeError("x")  # un envío fallido se vuelve a intentar
    maker.last.learned_kinds = frozenset({"service"})
    r.tick()
    r.tick()
    env.writer.command_error = None
    r.tick()
    r.tick()
    assert state()[-1].value == "service"
    r.core.shutdown(5.0)


def test_la_red_aprendida_se_persiste_una_vez() -> None:
    env = Env()
    maker = CollectorFactory("arp")
    r = rig(env, cfg("arp"), {"arp": maker}).start()
    state = lambda: [c for c in env.writer.commands if isinstance(c, SetServiceState)]  # noqa: E731
    r.tick()
    assert not state()  # aún aprendiendo
    maker.last.learning = False
    r.tick()
    r.tick()
    assert [(c.key, c.value) for c in state()] == [("network_learned", "1")]
    r.core.shutdown(5.0)


def test_un_paso_que_falla_no_detiene_la_supervision() -> None:
    env = Env()
    r = rig(env).start()
    r.core.engine.tick = lambda: (_ for _ in ()).throw(RuntimeError("fallo"))  # type: ignore[method-assign]
    r.tick()
    assert r.core.health().tick_errors == 1
    assert any(isinstance(c, Heartbeat) for c in env.writer.commands)  # los demás pasos se ejecutaron
    r.core.shutdown(5.0)


# ----------------------------------------------------------- salud -> alertas
def test_presion_nivel_2_genera_tamper_9_una_vez_por_transicion_y_hora(shipped: LoadResult) -> None:
    env = Env()
    env.load_result = shipped
    r = rig(env).start()
    env.writer.pressure_level = 1
    r.tick()
    assert not env.writer.tamper_details()
    env.writer.pressure_level = 2
    r.tick()
    r.tick()
    # SEC-01: con presión dura los eventos Media+ (y su alerta) se guardan sin esperar
    assert alert_ids(env) == ["TG-TMP-005"]
    details = env.writer.tamper_details()
    assert len(details) == 1 and details[0].startswith("presión de almacenamiento crítica")
    env.writer.pressure_level = 0
    r.tick(10.0)
    env.writer.pressure_level = 2  # otra transición dentro de la hora: limitada y contada
    r.tick(10.0)
    env.writer.pressure_level = 0
    r.tick(10.0)
    env.writer.pressure_level = 2
    r.tick(10.0)
    assert alert_ids(env) == ["TG-TMP-005"]
    env.writer.pressure_level = 0
    r.tick(3700.0)
    env.writer.pressure_level = 2
    r.tick(10.0)
    assert alert_ids(env) == ["TG-TMP-005", "TG-TMP-005"]
    assert env.writer.events()[-1].event.details["Count"] == "3"  # SEC-08: las reentradas suprimidas se informan
    r.core.shutdown(5.0)


def test_descartes_generan_tamper_10_con_el_numero_acumulado() -> None:
    env = Env()
    r = rig(env).start()
    env.writer.dropped = 5
    r.tick()
    first = env.writer.events()[-1].event
    assert first.details["Count"] == "5" and "saturación" in first.details["Detail"]
    env.writer.dropped = 9  # dentro de la hora: no se avisa, se acumula
    r.tick(60.0)
    assert len(env.writer.events()) == 1
    r.tick(3600.0)
    assert env.writer.events()[-1].event.details["Count"] == "4"
    r.tick(10.0)
    assert len(env.writer.events()) == 2  # nada nuevo, nada que avisar
    r.core.shutdown(5.0)


def test_descartes_por_presion_incluyen_los_info_de_la_canalizacion() -> None:
    env = Env()
    r = rig(env).start()
    env.writer.dropped_pressure = 2
    r.core.pipeline._stats.pressure_dropped = 3  # type: ignore[union-attr]
    r.tick()
    event = env.writer.events()[-1].event
    assert event.details["Count"] == "5" and "presión" in event.details["Detail"]
    r.core.shutdown(5.0)


def test_escritor_detenido_alerta_y_el_servicio_termina_con_fallo() -> None:
    env = Env()
    r = rig(env).start()
    env.writer.failed = True
    r.tick()
    assert r.core.fatal == "almacenamiento detenido"
    # (el escritor está caído: la alerta se intentó entregar a la cola local)
    assert "almacenamiento detenido" in env.writer.tamper_details() or r.core._pending_obs
    stop = threading.Event()
    assert r.core.run(stop) == 1  # run() termina por sí solo con código de fallo
    r.core.shutdown(5.0)


def test_errores_de_medicion_de_disco_solo_dejan_una_nota() -> None:
    env = Env()
    r = rig(env).start()
    env.writer.disk_check_errors = 3
    r.tick()
    assert "3 errores" in r.core.health().notes["disk_check"] and not env.writer.events()
    r.core.shutdown(5.0)


@pytest.mark.parametrize(
    "code,needle",
    [
        ("writer_unverifiable", "verificar el proceso escritor"),
        ("workers_saturated", "trabajadores bloqueados"),
        ("snapshot_partial", "lectura parcial por tiempo"),
    ],
)
def test_colector_degradado_por_codigo_genera_tamper_10_una_vez_por_hora(code: str, needle: str) -> None:
    env = Env()
    maker = CollectorFactory("evtlog-security")
    r = rig(env, cfg("security"), {"evtlog-security": maker}).start()
    maker.last.state = "degraded"
    maker.last.reason = "texto libre que no se interpreta"
    maker.last.codes = frozenset({code})
    r.tick()
    r.tick()
    events = [e.event for e in env.writer.events()]
    assert len(events) == 1 and needle in events[0].details["Detail"]
    assert events[0].details["Channel"] == "evtlog-security"
    r.tick(3700.0)
    assert len(env.writer.events()) == 2
    r.core.shutdown(5.0)


def test_colector_degradado_por_otros_motivos_no_genera_alerta() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    maker.last.state = "degraded"
    maker.last.reason = "notificaciones del registro no disponibles (se consulta por intervalo)"
    r.tick()
    assert not env.writer.events()
    r.core.shutdown(5.0)


def test_alerta_gate_una_por_clave_y_ventana() -> None:
    mono = Mono()
    gate = AlertGate(mono, 100.0)
    assert gate.allow("a") and not gate.allow("a") and gate.allow("b")
    mono.advance(99.0)
    assert not gate.allow("a")
    mono.advance(2.0)
    assert gate.allow("a")


# ------------------------------------------------------------------------- parada
def test_parada_ordenada_vacia_y_cierra_el_escritor_despues_de_los_colectores() -> None:
    env = Env()
    log = env.writer.log
    makers = {n: CollectorFactory(n, log) for n in ("evtlog-security", "tamper")}
    r = rig(env, cfg("security", "tamper"), makers).start()
    stages: list[str] = []
    report = r.core.shutdown(10.0, progress=stages.append)
    order = [x for x in log if x.startswith(("stop", "writer.flush", "writer.close"))]
    assert order == ["stop tamper", "stop evtlog-security", "writer.flush", "writer.close"]
    assert stages == ["deteniendo tamper", "deteniendo evtlog-security", "guardando datos", "cerrando el almacenamiento", "detenido"]
    assert report.clean and report.writer_closed and report.flushed
    assert isinstance(env.writer.commands[-1], Heartbeat)  # último latido: acota el "hueco" del próximo arranque


def test_parada_con_un_colector_colgado_no_excede_el_plazo_y_lo_informa() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    c = maker.last
    c.stop_delay = 0.2
    c.state = "running"
    c.stop = lambda timeout=5.0: (c.stopped.append(timeout), threading.Event().wait(0.2))[0]  # type: ignore[method-assign]
    t0 = time.monotonic()
    report = r.core.shutdown(1.0)
    assert time.monotonic() - t0 < 2.0
    assert report.stuck == ("tamper",) and not report.clean
    assert c.stopped and c.stopped[0] <= 0.6 + 1e-6  # el plazo de cada colector está acotado
    assert env.writer.log[-1] == "writer.close"  # el almacenamiento se cierra igualmente


def test_parada_informa_si_el_escritor_no_vacio_o_no_cerro() -> None:
    env = Env()
    env.writer.flush_result = False
    env.writer.close_result = False
    r = rig(env).start()
    report = r.core.shutdown(5.0)
    assert not report.clean and not report.flushed and not report.writer_closed


def test_parada_tras_un_arranque_fallido_no_falla() -> None:
    env = Env()
    env.insecure = {"C:\\PD\\Tangie-EDR"}
    core = rig(env).core
    with pytest.raises(InsecurePathError):
        core.startup()
    assert core.shutdown(1.0).clean


def test_run_arranca_supervisa_y_se_detiene_con_el_evento() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker})
    r.core.startup()
    stop = threading.Event()
    result: list[int] = []
    t = threading.Thread(target=lambda: result.append(r.core.run(stop)))
    t.start()
    deadline = time.monotonic() + 5
    while r.core.health().ticks < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    stop.set()
    t.join(5)
    assert not t.is_alive() and result == [0] and maker.last.started == 1
    r.core.shutdown(5.0)


def test_run_exige_startup() -> None:
    with pytest.raises(RuntimeError):
        rig().core.run(threading.Event())
    with pytest.raises(RuntimeError):
        _ = ServiceCore(paths_for("C:\\PD"), None).config


# ------------------------------------------------------- endurecimiento (2)
def test_sec14_alive_manda_sobre_health_un_colector_que_dice_stopped_pero_su_hilo_vive() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    c = maker.last
    c.hung = True
    c.state = "stopped"  # health() se adelanta: dice "stopped" antes de la unión del hilo
    assert c.health().state == "stopped" and c.alive()
    for _ in range(3):
        r.tick()
    assert len(maker.instances) == 1 and r.core.slots[0].instance is c  # nunca dos instancias
    assert "bloqueado al reiniciar" in r.core.health().notes["restart:tamper"]
    c.hung = False  # el hilo por fin termina
    r.tick()
    assert len(maker.instances) == 2 and "restart:tamper" not in r.core.health().notes
    r.core.shutdown(5.0)


def test_sec14_sin_alive_se_falla_cerrado() -> None:
    class Legacy:
        name = "tamper"

        def __init__(self) -> None:
            self.n = 0

        def start(self) -> None:
            self.n += 1

        def stop(self, timeout: float = 5.0) -> None:
            return None

        def health(self) -> CollectorHealth:
            return CollectorHealth(name="tamper", state="stopped")

    made: list[Legacy] = []
    r = rig(makers={"tamper": lambda ctx: made.append(Legacy()) or made[-1]}).start()
    r.tick()
    assert len(made) == 1 and "bloqueado al reiniciar" in r.core.health().notes["restart:tamper"]
    assert ServiceCore._alive(object()) is True


def test_sec14_shutdown_informa_los_colgados_con_alive_aunque_health_diga_stopped() -> None:
    maker = CollectorFactory("tamper")
    r = rig(makers={"tamper": maker}).start()
    c = maker.last
    c.hung = True
    c.state = "stopped"
    report = r.core.shutdown(2.0)
    assert report.stuck == ("tamper",) and not report.clean


def test_d3_colector_bloqueado_agotado_en_modo_servicio_termina_el_proceso() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    r.core.fatal_on_stuck = True
    c = maker.last
    c.hung = True
    c.state = "stopped"
    for _ in range(6):
        r.tick(10.0)
    assert r.core.health().gave_up == ("tamper",) and r.core.fatal == "colector bloqueado: tamper"
    assert "colector detenido: se agotaron los reinicios" in env.writer.tamper_details()
    assert r.core.run(threading.Event()) == 1  # run() sale con código de fallo: el SCM reinicia el proceso
    c.hung = False
    r.core.shutdown(5.0)


def test_d3_en_depuracion_solo_alerta_y_anota() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    c = maker.last
    c.hung = True
    c.state = "stopped"
    for _ in range(6):
        r.tick(10.0)
    assert r.core.health().gave_up == ("tamper",) and r.core.fatal is None
    assert "no se puede detener" in r.core.health().notes["stuck:tamper"]
    assert "colector detenido: se agotaron los reinicios" in env.writer.tamper_details()
    c.hung = False
    r.core.shutdown(5.0)


def test_d3_un_colector_fallido_agotado_no_es_fatal_aunque_estemos_en_modo_servicio() -> None:
    maker = CollectorFactory("tamper", dies=True)
    r = rig(makers={"tamper": maker}).start()
    r.core.fatal_on_stuck = True
    maker.instances[0].state = "failed"
    for _ in range(7):
        r.tick(10.0)
    assert r.core.health().gave_up == ("tamper",) and r.core.fatal is None
    r.core.shutdown(5.0)


def test_d3_run_service_activa_fatal_on_stuck_solo_como_servicio() -> None:
    from test_service_service import FakeCore, paths_for as _p  # noqa: F401
    from tangie.service import service as svc

    for hosted in (True, False):
        core = FakeCore()
        svc.run_service(
            threading.Event(), hosted_by_scm=hosted, paths_fn=lambda: paths_for("C:\\x"),
            core_factory=lambda p: core, harden=lambda: None, check_runtime=lambda p, **k: None,
        )  # fmt: skip
        assert core.fatal_on_stuck is hosted


# ------------------------------------------------------- endurecimiento (1)
def test_sec02_cada_observacion_del_nucleo_se_evalua_al_llegar_aunque_haya_una_retenida() -> None:
    env = Env()
    r = rig(env)
    r.core.startup()
    first = {"n": 0}

    def verdict(item):
        first["n"] += 1
        return "rejected" if first["n"] == 1 else "accepted"  # solo el primer registro se rechaza

    env.writer.verdict = verdict
    r.core._emit_tamper(7, {"Detail": "a"})
    r.core._emit_tamper(7, {"Detail": "b"})
    assert env.writer.tamper_details() == ["b"] and len(r.core._pending_obs) == 1  # la 2ª no esperó a la 1ª
    r.core.tick()
    assert sorted(env.writer.tamper_details()) == ["a", "b"] and not r.core._pending_obs


def test_sec02_las_alertas_descartadas_por_desborde_se_cuentan_en_los_descartes() -> None:
    env = Env()
    r = rig(env).start()
    env.writer.verdict = lambda item: "rejected"
    for i in range(core_mod.MAX_PENDING_OBSERVATIONS + 3):
        r.core._emit_tamper(7, {"Detail": f"d{i}"})
    assert "3 alertas" in r.core.health().notes["alerts_dropped"]
    env.writer.verdict = lambda item: "accepted"
    r.core._retry_pending()
    r.tick()
    assert env.writer.events()[-1].event.details["Count"] == "3"


def test_sec08_los_descartes_sinteticos_de_los_colectores_se_incluyen() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    maker.last.synthetic_dropped = 4
    r.tick()
    event = env.writer.events()[-1].event
    assert event.details["Count"] == "4" and "descartados" in event.details["Detail"]


def test_sec04_un_colector_que_no_se_detiene_no_se_duplica_y_se_reintenta() -> None:
    env = Env()
    maker = CollectorFactory("tamper")
    r = rig(env, makers={"tamper": maker}).start()
    first = maker.last
    first.hung = True  # stop() no lo detiene: su hilo sigue vivo
    slot = r.core.slots[0]
    r.core._restart(slot, r.mono(), counted=False)
    assert len(maker.instances) == 1 and slot.instance is first  # sin segunda instancia
    assert "bloqueado al reiniciar" in r.core.health().notes["restart:tamper"]
    first.hung = False
    first.state = "stopped"
    r.core._restart(slot, r.mono(), counted=False)
    assert len(maker.instances) == 2 and "restart:tamper" not in r.core.health().notes
    r.core.shutdown(5.0)


def test_sec04_la_marca_del_canal_solo_se_quita_si_el_vaciado_salio_bien() -> None:
    env = Env()
    maker = CollectorFactory("evtlog-sysmon")
    r = rig(env, cfg("sysmon"), {"evtlog-sysmon": maker}).start()
    env.writer.flush_result = False
    maker.last.state = "failed"
    r.tick()
    assert len(maker.instances) == 2 and env.writer.cleared == []  # reinició, pero sin quitar la marca
    env.writer.flush_result = True
    maker.last.state = "failed"
    r.tick()
    assert env.writer.cleared == [SYSMON_CHANNEL]
    r.core.shutdown(5.0)


def test_sec12_el_aprendizaje_de_la_instancia_vieja_se_guarda_antes_de_releer_el_estado() -> None:
    env = Env()
    log: list[str] = []
    maker = CollectorFactory("persistence", log)
    r = rig(env, cfg("persistence"), {"persistence": maker}).start()
    maker.last.learned_kinds = frozenset({"service"})
    maker.last.state = "failed"
    env.writer.log = log
    r.tick()
    cmds = [c for c in env.writer.commands if isinstance(c, SetServiceState)]
    assert [(c.key, c.value) for c in cmds] == [("persistence_learned_kinds", "service")]
    # orden: parada -> (guardado del aprendizaje) -> vaciado -> arranque de la nueva instancia
    assert log.index("stop persistence") < log.index("writer.flush") < len(log) - 1
    assert log[-1] == "start persistence"
    r.core.shutdown(5.0)


def test_sec10_las_reglas_de_desarrollo_se_alertan_al_arrancar() -> None:
    env = Env()
    r = rig(env, frozen=False)
    r.core.startup()
    assert "reglas de desarrollo sin verificar" in env.writer.tamper_details()
    env2 = Env()
    rig(env2, frozen=True).core.startup()
    assert "reglas de desarrollo sin verificar" not in env2.writer.tamper_details()


# --------------------------------------------------------- reglas de desarrollo
def test_stage_dev_rules_copia_sin_obsoletos_y_con_directorio_seguro(tmp_path: Path) -> None:
    src = tmp_path / "res" / "rules"
    src.mkdir(parents=True)
    (src / "a.yml").write_bytes(b"rules: []\n")
    (src / "regex_manifest.json").write_bytes(b"[]")
    (src / "notas.txt").write_bytes(b"no se copia")
    paths = paths_for(str(tmp_path))
    paths = type(paths)(**{**paths.__dict__, "resources_dir": str(tmp_path / "res"), "data_root": str(tmp_path / "data")})
    secured: list[tuple] = []

    def secure(path: str, allow: bool = False, *, root: str) -> None:
        secured.append((path, allow, root))
        os.makedirs(path, exist_ok=True)

    dst = stage_dev_rules(paths, "RAIZ", secure_directory=secure)
    assert dst == str(tmp_path / "data" / "dev-rules") and secured == [(dst, False, "RAIZ")]
    assert sorted(os.listdir(dst)) == ["a.yml", "regex_manifest.json"]
    (Path(dst) / "vieja.yml").write_bytes(b"x")
    (src / "a.yml").write_bytes(b"rules: [] # nueva\n")
    stage_dev_rules(paths, "RAIZ", secure_directory=secure)
    assert sorted(os.listdir(dst)) == ["a.yml", "regex_manifest.json"]
    assert (Path(dst) / "a.yml").read_bytes() == b"rules: [] # nueva\n"


def test_stage_dev_rules_rechaza_archivos_demasiado_grandes_y_origenes_ilegibles(tmp_path: Path) -> None:
    src = tmp_path / "res" / "rules"
    src.mkdir(parents=True)
    (src / "grande.yml").write_bytes(b"x" * (64 * 1024 + 1))
    paths = paths_for(str(tmp_path))
    paths = type(paths)(**{**paths.__dict__, "resources_dir": str(tmp_path / "res"), "data_root": str(tmp_path / "data")})
    secure = lambda path, allow=False, *, root: os.makedirs(path, exist_ok=True)  # noqa: E731
    with pytest.raises(StageError, match="grande"):
        stage_dev_rules(paths, "R", secure_directory=secure)
    missing = type(paths)(**{**paths.__dict__, "resources_dir": str(tmp_path / "no-existe")})
    with pytest.raises(StageError):
        stage_dev_rules(missing, "R", secure_directory=secure)


def test_error_de_preparacion_de_reglas_de_desarrollo_se_trata_como_reglas_no_cargadas() -> None:
    env = Env()
    deps = env.deps()

    def broken(paths, root):
        raise StageError("sin permiso")

    deps.stage_rules = broken
    r = Rig(env, cfg("tamper"), frozen=False)
    r.core._deps = deps
    r.core.startup()
    assert env.writer.tamper_details() == ["reglas de detección rechazadas: no se pudieron cargar"]
